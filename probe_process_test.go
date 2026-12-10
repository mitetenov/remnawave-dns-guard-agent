package agent

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"strconv"
	"sync"
	"testing"
	"time"
)

const fakeXrayEnv = "DNS_GUARD_FAKE_XRAY_DELAY"

// TestMain lets the test binary stand in for Xray: it reads the inbound port
// from the generated config, waits to simulate a slow start, then answers
// every proxied request.
func TestMain(m *testing.M) {
	if delay := os.Getenv(fakeXrayEnv); delay != "" {
		runFakeXray(delay)
		return
	}
	os.Exit(m.Run())
}

func runFakeXray(delay string) {
	if len(os.Args) != 4 || os.Args[1] != "run" || os.Args[2] != "-config" {
		os.Exit(2)
	}
	raw, err := os.ReadFile(os.Args[3])
	if err != nil {
		os.Exit(2)
	}
	var config struct {
		Inbounds []struct {
			Port int `json:"port"`
		} `json:"inbounds"`
	}
	if json.Unmarshal(raw, &config) != nil || len(config.Inbounds) != 1 {
		os.Exit(2)
	}
	wait, _ := time.ParseDuration(delay)
	time.Sleep(wait)
	listener, err := net.Listen("tcp4", net.JoinHostPort("127.0.0.1", strconv.Itoa(config.Inbounds[0].Port)))
	if err != nil {
		os.Exit(3)
	}
	_ = http.Serve(listener, http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusNoContent) }))
}

func TestProbeLatencyExcludesXrayStartup(t *testing.T) {
	executable, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv(fakeXrayEnv, "600ms")
	a := &Agent{Settings: Settings{XrayBin: executable, ProbeURLs: []string{"http://probe.example.test/generate_204"}}}
	job := syntheticJobs()[0]
	result := a.probe(context.Background(), job)
	if !result.OK || result.LatencyMS == nil {
		t.Fatalf("probe through fake Xray failed: %+v %v", result, result.Error)
	}
	if *result.LatencyMS >= 500 {
		t.Fatalf("latency %.1f ms includes Xray start-up", *result.LatencyMS)
	}
}

func TestProbePortReservationsAreUnique(t *testing.T) {
	const probes = 64
	ports := make(chan int, probes)
	releases := make(chan func(), probes)
	var wg sync.WaitGroup
	for range probes {
		wg.Go(func() {
			port, release, err := probePorts.reserve()
			if err != nil {
				t.Error(err)
				return
			}
			ports <- port
			releases <- release
		})
	}
	wg.Wait()
	close(ports)
	close(releases)
	seen := map[int]bool{}
	for port := range ports {
		if seen[port] {
			t.Fatalf("port %d was reserved twice", port)
		}
		seen[port] = true
	}
	for release := range releases {
		release()
	}
	probePorts.mu.Lock()
	defer probePorts.mu.Unlock()
	if len(probePorts.inUse) != 0 {
		t.Fatalf("released ports remain reserved: %v", probePorts.inUse)
	}
}
