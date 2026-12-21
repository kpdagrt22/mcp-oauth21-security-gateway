package observability

import (
	"net/http"
	"time"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/trace"
)

var w3cPropagator propagation.TextMapPropagator = propagation.TraceContext{}

type statusRecorder struct {
	http.ResponseWriter
	status int
}

func (r *statusRecorder) WriteHeader(status int) {
	if r.status == 0 {
		r.status = status
	}
	r.ResponseWriter.WriteHeader(status)
}

func (r *statusRecorder) Write(body []byte) (int, error) {
	if r.status == 0 {
		r.status = http.StatusOK
	}
	return r.ResponseWriter.Write(body)
}

func (r *statusRecorder) Unwrap() http.ResponseWriter {
	return r.ResponseWriter
}

// HTTPMiddleware extracts W3C trace context, creates a server span, records
// bounded HTTP metrics, and emits a structured access log without headers,
// bodies, query strings, or tokens.
func (t *Telemetry) HTTPMiddleware(next http.Handler) http.Handler {
	if t == nil {
		return next
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		route := routeLabel(r.URL.Path)
		method := normalizeHTTPMethod(r.Method)

		ctx := ExtractTraceContext(r.Context(), r.Header)
		var span trace.Span
		if t.Tracer != nil {
			ctx, span = t.Tracer.Start(ctx, "HTTP "+method+" "+route,
				trace.WithSpanKind(trace.SpanKindServer),
				trace.WithAttributes(
					attribute.String("http.request.method", method),
					attribute.String("http.route", route),
				),
			)
		} else {
			span = trace.SpanFromContext(ctx)
		}

		recorder := &statusRecorder{ResponseWriter: w}
		defer func() {
			status := recorder.status
			if status == 0 {
				status = http.StatusOK
			}
			duration := time.Since(start)
			span.SetAttributes(attribute.Int("http.response.status_code", status))
			if status >= http.StatusInternalServerError {
				span.SetStatus(codes.Error, "server error")
			}
			span.End()

			if t.Metrics != nil {
				t.Metrics.ObserveHTTP(method, route, status, duration)
			}
			if t.Logger != nil {
				t.Logger.InfoContext(ctx, "http request completed",
					"method", method,
					"route", route,
					"status", status,
					"duration_ms", duration.Milliseconds(),
				)
			}
		}()

		next.ServeHTTP(recorder, r.WithContext(ctx))
	})
}
