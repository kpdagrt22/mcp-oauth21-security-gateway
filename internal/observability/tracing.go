package observability

import (
	"context"
	"errors"
	"net/url"
	"strings"

	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"
)

// TracingConfig controls OpenTelemetry tracer provider construction.
type TracingConfig struct {
	Endpoint    string
	ServiceName string
	Environment string
}

type tracerOptions struct {
	exporter sdktrace.SpanExporter
}

// TracerProviderOption customizes tracer provider construction (used in tests).
type TracerProviderOption func(*tracerOptions)

// WithSpanExporter injects an explicit span exporter instead of OTLP/HTTP.
func WithSpanExporter(exporter sdktrace.SpanExporter) TracerProviderOption {
	return func(options *tracerOptions) {
		options.exporter = exporter
	}
}

// NewTracerProvider constructs a TracerProvider. With an empty endpoint and no
// exporter option, spans carry valid W3C trace IDs locally but are not exported
// over the network, so development and distroless runtime need no collector.
func NewTracerProvider(ctx context.Context, cfg TracingConfig, opts ...TracerProviderOption) (*sdktrace.TracerProvider, error) {
	var options tracerOptions
	for _, opt := range opts {
		if opt != nil {
			opt(&options)
		}
	}

	serviceName := strings.TrimSpace(cfg.ServiceName)
	if serviceName == "" {
		serviceName = "mcp-oauth21-security-gateway"
	}
	attrs := []attribute.KeyValue{attribute.String("service.name", serviceName)}
	if strings.TrimSpace(cfg.Environment) != "" {
		attrs = append(attrs, attribute.String("deployment.environment.name", strings.TrimSpace(cfg.Environment)))
	}
	res := resource.NewSchemaless(attrs...)

	providerOptions := []sdktrace.TracerProviderOption{
		sdktrace.WithResource(res),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.AlwaysSample())),
	}

	exporter := options.exporter
	if exporter == nil && strings.TrimSpace(cfg.Endpoint) != "" {
		target, err := otlpTracesEndpoint(cfg.Endpoint)
		if err != nil {
			return nil, err
		}
		otlpExporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(target))
		if err != nil {
			return nil, err
		}
		exporter = otlpExporter
	}
	if exporter != nil {
		providerOptions = append(providerOptions, sdktrace.WithBatcher(exporter))
	}

	return sdktrace.NewTracerProvider(providerOptions...), nil
}

// SetupTracing builds a TracerProvider and installs it, with the W3C trace
// context propagator, as the global OpenTelemetry configuration.
func SetupTracing(ctx context.Context, cfg TracingConfig) (*sdktrace.TracerProvider, error) {
	provider, err := NewTracerProvider(ctx, cfg)
	if err != nil {
		return nil, err
	}
	otel.SetTracerProvider(provider)
	otel.SetTextMapPropagator(propagation.TraceContext{})
	return provider, nil
}

func otlpTracesEndpoint(base string) (string, error) {
	parsed, err := url.Parse(strings.TrimSpace(base))
	if err != nil {
		return "", errors.New("observability: invalid OTLP/HTTP endpoint")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return "", errors.New("observability: OTLP/HTTP endpoint must use http or https")
	}
	if parsed.Host == "" || parsed.Fragment != "" {
		return "", errors.New("observability: OTLP/HTTP endpoint must include a host and no fragment")
	}
	path := strings.TrimRight(parsed.Path, "/")
	if path == "" {
		path = "/v1/traces"
	} else if !strings.HasSuffix(path, "/v1/traces") {
		path += "/v1/traces"
	}
	parsed.Path = path
	return parsed.String(), nil
}

// NewTracer returns the tracer for the given instrumentation scope.
func NewTracer(provider trace.TracerProvider, name string) trace.Tracer {
	if provider == nil {
		return noop.NewTracerProvider().Tracer(name)
	}
	return provider.Tracer(name)
}
