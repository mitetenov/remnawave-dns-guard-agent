package agent

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"
)

func TestBridgeUDPRequiresMatchingReply(t *testing.T) {
	for _, sample := range []struct {
		name, leg, password, want string
		corrupt                   bool
	}{
		{"nginx", "ingress", "", "ok", false}, {"wrong nginx reply", "ingress", "", "unexpected_reply", true},
		{"quic", "upstream", "", "ok", false}, {"salamander", "upstream", "key", "ok", false},
		{"direct node", "direct_node", "", "ok", false}, {"direct node obfuscated", "direct_node", "key", "ok", false},
		{"direct node wrong response", "direct_node", "", "unexpected_reply", true},
		{"wrong connection id", "upstream", "key", "unexpected_reply", true},
	} {
		t.Run(sample.name, func(t *testing.T) {
			sock, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer sock.Close()
			done := make(chan error, 1)
			go func() {
				buf := make([]byte, 1500)
				n, peer, err := sock.ReadFromUDP(buf)
				if err != nil {
					done <- err
					return
				}
				packet := buf[:n]
				reply := []byte(nginxUDPReply)
				if sample.leg == "ingress" {
					if n != 32 || !bytes.HasPrefix(packet, []byte("DNSGuard-Ingress/1 ")) || sample.corrupt {
						reply = []byte("wrong reply")
					}
				} else {
					if sample.password != "" {
						salamanderXOR(packet[8:], sample.password, packet[:8])
						packet = packet[8:]
					}
					reply = make([]byte, 27)
					reply[0], reply[5], reply[14] = 0x80, 8, 8
					copy(reply[6:14], packet[15:23])
					copy(reply[15:23], packet[6:14])
					binary.BigEndian.PutUint32(reply[23:], 1)
					if sample.corrupt {
						reply[6] ^= 1
					}
					if sample.password != "" {
						salt := []byte("12345678")
						salamanderXOR(reply, sample.password, salt)
						reply = append(salt, reply...)
					}
				}
				_, err = sock.WriteToUDP(reply, peer)
				done <- err
			}()
			job := bridgeJob{IP: "127.0.0.1", Port: sock.LocalAddr().(*net.UDPAddr).Port, Transport: "udp", ObfsPassword: sample.password}
			if got := probeBridge(context.Background(), sample.leg, job); got != sample.want {
				t.Fatalf("got %s, want %s", got, sample.want)
			}
			if err := <-done; err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestSalamanderKeyDerivation(t *testing.T) {
	// Generated independently with hashlib.blake2b(b"key12345678",digest_size=32).
	p := make([]byte, 32)
	salamanderXOR(p, "key", []byte("12345678"))
	if hex.EncodeToString(p) != "5d5b440e58514d74186d12702ba970a8fcf892501b48cda399b878908c9cf258" {
		t.Fatal("incorrect Salamander wire mask")
	}
}

func TestBridgeRolePollsOnlyItsDiagnosticQueue(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/api/bridge/poll" || r.Method != "POST" {
			t.Errorf("unexpected endpoint %s", r.URL.Path)
		}
		var poll struct {
			AgentID   string `json:"agent_id"`
			ControlOK bool   `json:"control_ok"`
		}
		if err := json.NewDecoder(r.Body).Decode(&poll); err != nil || poll.AgentID != "edge" || !poll.ControlOK {
			t.Error("wrong bridge poll", err)
		}
		json.NewEncoder(w).Encode(map[string]any{"jobs": []bridgeJob{}})
	}))
	defer server.Close()
	settings := sampleSettings()
	settings.Role, settings.AgentID, settings.ControlPlaneURL, settings.AllowInsecureHTTP = "bridge", "edge", server.URL, true
	a, err := New(settings)
	if err != nil {
		t.Fatal(err)
	}
	a.HeartbeatFile = t.TempDir() + "/heartbeat"
	a.CheckControls = func(context.Context) bool { return true }
	if _, err = a.Cycle(context.Background()); err != nil || !Healthy(a.HeartbeatFile, time.Now()) {
		t.Fatal("bridge poll or heartbeat failed", err)
	}
}

func TestBridgeReportProtocol(t *testing.T) {
	observations := []bridgeObservation{
		{JobID: "one", Leg: "ingress", Reason: "ok"},
		{JobID: "two", Leg: "direct_node", Reason: "control_unhealthy"},
	}
	for _, tc := range []struct {
		name    string
		batch   bool
		reply   string
		wantErr bool
	}{
		{"legacy", false, `{"accepted":true}`, false},
		{"batch with expired lease", true, `{"accepted":1}`, false},
		{"replayed batch", true, `{"accepted":0}`, false},
		{"invalid acknowledgement", true, `{}`, true},
		{"impossible count", true, `{"accepted":3}`, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var got []bridgeObservation
			calls := 0
			server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				calls++
				var data struct {
					bridgeObservation
					AgentID string              `json:"agent_id"`
					Results []bridgeObservation `json:"results"`
				}
				if err := json.NewDecoder(r.Body).Decode(&data); err != nil || data.AgentID != "edge" {
					t.Errorf("bad report: %+v, %v", data, err)
				}
				if tc.batch {
					if r.URL.Path != "/api/bridge/results" || data.JobID != "" {
						t.Errorf("unexpected batch submission: %s %+v", r.URL.Path, data)
					}
					got = append(got, data.Results...)
				} else {
					if r.URL.Path != "/api/bridge/result" || data.Results != nil {
						t.Errorf("unexpected legacy submission: %s %+v", r.URL.Path, data)
					}
					got = append(got, data.bridgeObservation)
				}
				_, _ = w.Write([]byte(tc.reply))
			}))
			settings := sampleSettings()
			settings.AllowInsecureHTTP, settings.ControlPlaneURL, settings.AgentID = true, server.URL, "edge"
			a, err := New(settings)
			if err != nil {
				t.Fatal(err)
			}
			err = a.reportBridgeObservations(t.Context(), observations, tc.batch)
			server.Close()
			if (err != nil) != tc.wantErr || !slices.Equal(got, observations) || tc.batch && calls != 1 || !tc.batch && calls != len(observations) {
				t.Fatalf("reports=%+v calls=%d error=%v", got, calls, err)
			}
		})
	}
}

func TestBridgeWorkerRejectsMismatchedLeg(t *testing.T) {
	for _, tc := range []struct{ roleLeg, jobLeg string }{
		{"upstream", "direct_node"}, {"ingress", "upstream"}, {"ingress", "unknown"},
	} {
		raw, err := json.Marshal([]bridgeJob{{ID: "job", IP: "8.8.8.8", Port: 443, Transport: "tcp", Leg: tc.jobLeg}})
		if err != nil {
			t.Fatal(err)
		}
		if got := (&Agent{}).runBridgeJobs(context.Background(), tc.roleLeg, raw, false); got != ErrBackendProtocol {
			t.Fatalf("%+v: %v", tc, got)
		}
	}
}
