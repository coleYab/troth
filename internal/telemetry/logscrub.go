package telemetry

import (
	"context"
	"log/slog"
	"reflect"
	"strings"
)

var piiFields = map[string]bool{
	"dob":           true,
	"date_of_birth": true,
	"fin":           true,
	"ssn":           true,
	"passport":      true,
	"national_id":   true,
}

func ScrubLogAttrs(attrs ...slog.Attr) []slog.Attr {
	res := make([]slog.Attr, 0, len(attrs))
	for _, a := range attrs {
		if isPIIKey(a.Key) {
			res = append(res, slog.String(a.Key, "[REDACTED]"))
			continue
		}
		if a.Value.Kind() == slog.KindAny {
			v := a.Value.Any()
			if v != nil {
				rt := reflect.TypeOf(v)
				if rt != nil && rt.Kind() == reflect.Struct {
					a.Value = slog.StringValue("[REDACTED_STRUCT]")
				}
			}
		}
		res = append(res, a)
	}
	return res
}

func isPIIKey(key string) bool {
	lower := strings.ToLower(key)
	return piiFields[lower]
}

type LogScrubHandler struct {
	next slog.Handler
}

func NewLogScrubHandler(next slog.Handler) *LogScrubHandler {
	return &LogScrubHandler{next: next}
}

func (h *LogScrubHandler) Enabled(ctx context.Context, level slog.Level) bool {
	return h.next.Enabled(ctx, level)
}

func (h *LogScrubHandler) Handle(ctx context.Context, r slog.Record) error {
	var scrubbed []slog.Attr
	r.Attrs(func(a slog.Attr) bool {
		if isPIIKey(a.Key) {
			scrubbed = append(scrubbed, slog.String(a.Key, "[REDACTED]"))
		} else {
			scrubbed = append(scrubbed, a)
		}
		return true
	})

	rec := slog.NewRecord(r.Time, r.Level, r.Message, r.PC)
	for _, a := range scrubbed {
		rec.AddAttrs(a)
	}
	return h.next.Handle(ctx, rec)
}

func (h *LogScrubHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	return &LogScrubHandler{next: h.next.WithAttrs(ScrubLogAttrs(attrs...))}
}

func (h *LogScrubHandler) WithGroup(name string) slog.Handler {
	return &LogScrubHandler{next: h.next.WithGroup(name)}
}
