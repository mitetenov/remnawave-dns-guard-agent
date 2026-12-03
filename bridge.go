package agent

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"syscall"
	"time"

	"golang.org/x/crypto/blake2b"
)

const nginxUDPReply = "dns-guard-ingress-v1"

type bridgeJob struct {
	ID           string `json:"job_id"`
	Leg          string `json:"leg,omitempty"`
	IP           string `json:"ip"`
	Port         int    `json:"port"`
	Transport    string `json:"transport"`
	ObfsPassword string `json:"obfs_password,omitempty"`
}

type bridgeObservation struct {
	JobID  string `json:"job_id"`
	Leg    string `json:"leg"`
	Reason string `json:"reason"`
}

func (a *Agent) bridgeCycle(ctx context.Context, healthy bool) (time.Duration, error) {
	response, err := a.api(ctx, "/api/bridge/poll", map[string]any{"agent_id": a.Settings.AgentID, "control_ok": healthy})
	if err != nil {
		return 0, err
	}
	if err = writeHeartbeat(a.HeartbeatFile, time.Now()); err != nil {
		return 0, err
	}
	return 10 * time.Second, a.runBridgeJobs(ctx, "upstream", response["jobs"], string(response["bridge_batch_results"]) == "true")
}

func (a *Agent) runBridgeJobs(ctx context.Context, leg string, raw json.RawMessage, batch bool) error {
	var jobs []bridgeJob
	if strictJSON(raw, &jobs) != nil || jobs == nil || len(jobs) > MaxJobs {
		return ErrBackendProtocol
	}
	if len(jobs) == 0 {
		return nil
	}
	for i := range jobs {
		job := &jobs[i]
		if job.Leg == "" {
			job.Leg = leg
		} else if leg != "ingress" || job.Leg != "direct_node" {
			return ErrBackendProtocol
		}
		ip, err := netip.ParseAddr(job.IP)
		if err != nil || !ip.Is4() || !PublicAddress(ip) || !identifierPattern.MatchString(job.ID) ||
			job.Port < 1 || job.Port > 65535 || !oneOf(job.Transport, "tcp", "udp") || !bounded(job.ObfsPassword, 2048) ||
			job.ObfsPassword != "" && (job.Transport != "udp" || job.Leg == "ingress") {
			return ErrBackendProtocol
		}
	}
	results := make(chan bridgeObservation, len(jobs))
	for _, job := range jobs {
		go func() {
			results <- bridgeObservation{JobID: job.ID, Leg: job.Leg, Reason: probeBridge(ctx, job.Leg, job)}
		}()
	}
	observations := make([]bridgeObservation, 0, len(jobs))
	for range jobs {
		observations = append(observations, <-results)
	}
	if !a.CheckControls(ctx) {
		for i := range observations {
			observations[i].Reason = "control_unhealthy"
		}
	}
	return a.reportBridgeObservations(ctx, observations, batch)
}

func (a *Agent) reportBridgeObservations(ctx context.Context, observations []bridgeObservation, batch bool) error {
	if batch {
		response, err := a.api(ctx, "/api/bridge/results", map[string]any{"agent_id": a.Settings.AgentID, "results": observations})
		if err != nil {
			return err
		}
		var accepted *int
		if json.Unmarshal(response["accepted"], &accepted) != nil || accepted == nil || *accepted < 0 || *accepted > len(observations) {
			return ErrBackendProtocol
		}
		return nil
	}
	var reportErr error
	for _, result := range observations {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		_, err := a.api(ctx, "/api/bridge/result", map[string]any{"agent_id": a.Settings.AgentID, "leg": result.Leg, "job_id": result.JobID, "reason": result.Reason})
		if err != nil {
			reportErr = err
		}
	}
	return reportErr
}

func probeBridge(parent context.Context, leg string, job bridgeJob) string {
	ctx, cancel := context.WithTimeout(parent, 4*time.Second)
	defer cancel()
	conn, err := (&net.Dialer{}).DialContext(ctx, job.Transport+"4", net.JoinHostPort(job.IP, portString(job.Port)))
	if err != nil {
		return bridgeReason(err)
	}
	defer conn.Close()
	if job.Transport == "tcp" {
		return "ok"
	}
	deadline, _ := ctx.Deadline()
	if err = conn.SetDeadline(deadline); err != nil {
		return bridgeReason(err)
	}
	request := make([]byte, 32)
	rand.Read(request)
	var valid func([]byte) bool
	if leg == "ingress" {
		copy(request, "DNSGuard-Ingress/1 ")
		valid = func(reply []byte) bool { return string(reply) == nginxUDPReply }
	} else {
		request, valid = quicVersionProbe(job.ObfsPassword)
	}
	if _, err = conn.Write(request); err != nil {
		return bridgeReason(err)
	}
	reply := make([]byte, 2048)
	n, err := conn.Read(reply)
	if err != nil {
		return bridgeReason(err)
	}
	if !valid(reply[:n]) {
		return "unexpected_reply"
	}
	return "ok"
}

func bridgeReason(err error) string {
	var network net.Error
	switch {
	case errors.As(err, &network) && network.Timeout():
		return "timeout"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection_refused"
	default:
		return "connection_failed"
	}
}

// RFC 9000 sections 6 and 17.2.1. A reserved version elicits a Version
// Negotiation response carrying both of our connection IDs in reverse order.
func quicVersionProbe(password string) ([]byte, func([]byte) bool) {
	const reservedVersion = 0x1a2a3a4a
	packet := make([]byte, 1200)
	rand.Read(packet)
	packet[0] = 0xc0
	binary.BigEndian.PutUint32(packet[1:5], reservedVersion)
	packet[5], packet[14] = 8, 8
	dcid, scid := bytes.Clone(packet[6:14]), bytes.Clone(packet[15:23])
	if password != "" {
		salt := make([]byte, 8)
		rand.Read(salt)
		salamanderXOR(packet, password, salt)
		packet = append(salt, packet...)
	}
	return packet, func(reply []byte) bool {
		if password != "" {
			if len(reply) < 8 {
				return false
			}
			salamanderXOR(reply[8:], password, reply[:8])
			reply = reply[8:]
		}
		if len(reply) < 27 || (len(reply)-23)%4 != 0 || reply[0]&0x80 == 0 || binary.BigEndian.Uint32(reply[1:5]) != 0 ||
			reply[5] != 8 || reply[14] != 8 || !bytes.Equal(reply[6:14], scid) || !bytes.Equal(reply[15:23], dcid) {
			return false
		}
		hasVersion := false
		for offset := 23; offset < len(reply); offset += 4 {
			version := binary.BigEndian.Uint32(reply[offset:])
			if version == reservedVersion || version == 0 {
				return false
			}
			if version == 1 {
				hasVersion = true
			}
		}
		return hasVersion
	}
}

func salamanderXOR(payload []byte, password string, salt []byte) {
	key := blake2b.Sum256(append([]byte(password), salt...))
	for i := range payload {
		payload[i] ^= key[i%len(key)]
	}
}
