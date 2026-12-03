// Package otel implements a zero-dependency OpenTelemetry OTLP/HTTP JSON
// exporter for kguard events, alerts, and runtime metrics.
package otel

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/harry/kguard/internal/events"
	"github.com/harry/kguard/internal/rules"
)

// Exporter sends OTLP/HTTP JSON payloads to an OpenTelemetry collector.
type Exporter struct {
	Endpoint    string
	ServiceName string
	NodeName    string
	client      *http.Client
}

// NewExporter creates an OTLP/HTTP JSON exporter targeting endpoint (e.g. http://localhost:4318).
func NewExporter(endpoint, serviceName, nodeName string) *Exporter {
	if serviceName == "" {
		serviceName = "kguard"
	}
	return &Exporter{
		Endpoint:    strings.TrimRight(endpoint, "/"),
		ServiceName: serviceName,
		NodeName:    nodeName,
		client:      &http.Client{Timeout: 5 * time.Second},
	}
}

// ExportAlert sends an alert as an OTLP LogRecord to /v1/logs.
func (e *Exporter) ExportAlert(ctx context.Context, r rules.Rule, ev *events.Event, explanation string) error {
	if e == nil || e.Endpoint == "" || ev == nil {
		return nil
	}
	nowNano := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	attrs := []map[string]any{
		strAttr("kguard.rule", r.ID),
		strAttr("kguard.severity", string(r.Severity)),
		strAttr("kguard.mitre", r.Mitre),
		strAttr("event.kind", ev.Kind.String()),
		intAttr("process.pid", int64(ev.Pid)),
		intAttr("process.parent_pid", int64(ev.Ppid)),
		strAttr("process.executable.name", ev.Comm),
		strAttr("process.executable.path", ev.Filename),
		strAttr("user.name", ev.Username),
	}
	if ev.ContainerID != "" {
		attrs = append(attrs, strAttr("container.id", ev.ContainerID))
	}
	if ev.Namespace != "" {
		attrs = append(attrs, strAttr("k8s.namespace.name", ev.Namespace))
	}
	if ev.DstIP != nil {
		attrs = append(attrs, strAttr("network.peer.address", ev.DstIP.String()))
		attrs = append(attrs, intAttr("network.peer.port", int64(ev.Dport)))
	}

	body := explanation
	if body == "" {
		body = r.Description
	}
	payload := map[string]any{
		"resourceLogs": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						strAttr("service.name", e.ServiceName),
						strAttr("host.name", e.NodeName),
					},
				},
				"scopeLogs": []map[string]any{
					{
						"scope": map[string]any{"name": "github.com/harry/kguard"},
						"logRecords": []map[string]any{
							{
								"timeUnixNano":   nowNano,
								"severityNumber": severityNumber(r.Severity),
								"severityText":   strings.ToUpper(string(r.Severity)),
								"body":           map[string]any{"stringValue": body},
								"attributes":     attrs,
							},
						},
					},
				},
			},
		},
	}
	return e.postJSON(ctx, "/v1/logs", payload)
}

// ExportMetrics sends summary counters to /v1/metrics.
func (e *Exporter) ExportMetrics(ctx context.Context, eventsTotal, dropsTotal uint64) error {
	if e == nil || e.Endpoint == "" {
		return nil
	}
	nowNano := fmt.Sprintf("%d", time.Now().UTC().UnixNano())
	payload := map[string]any{
		"resourceMetrics": []map[string]any{
			{
				"resource": map[string]any{
					"attributes": []map[string]any{
						strAttr("service.name", e.ServiceName),
						strAttr("host.name", e.NodeName),
					},
				},
				"scopeMetrics": []map[string]any{
					{
						"scope": map[string]any{"name": "github.com/harry/kguard"},
						"metrics": []map[string]any{
							{
								"name": "kguard.events.received",
								"sum": map[string]any{
									"isMonotonic":            true,
									"aggregationTemporality": 2,
									"dataPoints": []map[string]any{
										{"timeUnixNano": nowNano, "asInt": fmt.Sprintf("%d", eventsTotal)},
									},
								},
							},
							{
								"name": "kguard.events.dropped",
								"sum": map[string]any{
									"isMonotonic":            true,
									"aggregationTemporality": 2,
									"dataPoints": []map[string]any{
										{"timeUnixNano": nowNano, "asInt": fmt.Sprintf("%d", dropsTotal)},
									},
								},
							},
						},
					},
				},
			},
		},
	}
	return e.postJSON(ctx, "/v1/metrics", payload)
}

func (e *Exporter) postJSON(ctx context.Context, path string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, e.Endpoint+path, bytes.NewReader(b))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := e.client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		return fmt.Errorf("otlp %s status %d", path, resp.StatusCode)
	}
	return nil
}

func strAttr(k, v string) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"stringValue": v}}
}

func intAttr(k string, v int64) map[string]any {
	return map[string]any{"key": k, "value": map[string]any{"intValue": fmt.Sprintf("%d", v)}}
}

func severityNumber(s rules.Severity) int {
	switch s {
	case rules.SevLow:
		return 9 // INFO
	case rules.SevMedium:
		return 13 // WARN
	case rules.SevHigh:
		return 17 // ERROR
	case rules.SevCritical:
		return 21 // FATAL
	default:
		return 9
	}
}
