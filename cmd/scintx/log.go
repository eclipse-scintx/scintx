// Copyright (c) 2026 Contributors to the Eclipse Foundation
//
// SPDX-License-Identifier: EPL-2.0

package main

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"os"
	"slices"
	"strconv"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/mattn/go-isatty"
)

// logTimeFormat matches the standard log package's date and time, which is
// the timestamp the default slog handler prints.
const logTimeFormat = "2006/01/02 15:04:05"

func setupLogger() {
	slog.SetDefault(slog.New(newColorHandler(os.Stderr)))
}

func newColorHandler(w io.Writer) slog.Handler {
	return &colorHandler{
		w:     w,
		mu:    &sync.Mutex{},
		color: useColor(w),
	}
}

// useColor reports whether w should carry ANSI color. A pipe, a file,
// NO_COLOR, or TERM=dumb stays plain so a collector does not store escape
// bytes. Git Bash is an MSYS pty rather than a Windows console, so a console
// check alone would miss it.
func useColor(w io.Writer) bool {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return false
	}
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	fd := f.Fd()
	if !isTerminal(fd) {
		return false
	}
	enableVirtualTerminal(fd)
	return true
}

// colorHandler writes one line in the same shape as the default slog
// handler: time, level, message, then key=value. Only the level word is
// colored.
type colorHandler struct {
	w     io.Writer
	mu    *sync.Mutex
	color bool
	group string
	attrs []prefixedAttr
}

type prefixedAttr struct {
	prefix string
	attr   slog.Attr
}

func (h *colorHandler) Enabled(_ context.Context, level slog.Level) bool {
	return level >= slog.LevelInfo
}

func (h *colorHandler) Handle(_ context.Context, r slog.Record) error {
	line := h.format(r)
	h.mu.Lock()
	defer h.mu.Unlock()
	_, err := h.w.Write(line)
	return err
}

func (h *colorHandler) WithAttrs(attrs []slog.Attr) slog.Handler {
	if len(attrs) == 0 {
		return h
	}
	h2 := *h
	h2.attrs = slices.Clone(h.attrs)
	for _, a := range attrs {
		h2.attrs = append(h2.attrs, prefixedAttr{prefix: h.group, attr: a})
	}
	return &h2
}

func (h *colorHandler) WithGroup(name string) slog.Handler {
	if name == "" {
		return h
	}
	h2 := *h
	h2.attrs = slices.Clone(h.attrs)
	h2.group = joinKey(h.group, name)
	return &h2
}

func (h *colorHandler) format(r slog.Record) []byte {
	t := r.Time
	if t.IsZero() {
		t = time.Now()
	}
	var b bytes.Buffer
	b.WriteString(t.Format(logTimeFormat))
	b.WriteByte(' ')
	b.WriteString(colorLevel(r.Level, h.color))
	b.WriteByte(' ')
	b.WriteString(r.Message)
	for _, a := range h.attrs {
		writeAttr(&b, a.prefix, a.attr)
	}
	r.Attrs(func(a slog.Attr) bool {
		writeAttr(&b, h.group, a)
		return true
	})
	b.WriteByte('\n')
	return b.Bytes()
}

func colorLevel(level slog.Level, on bool) string {
	name := level.String()
	if !on {
		return name
	}
	code := "32" // INFO, green
	switch {
	case level >= slog.LevelError:
		code = "31" // red
	case level >= slog.LevelWarn:
		code = "33" // yellow
	case level < slog.LevelInfo:
		code = "90" // gray
	}
	return "\033[" + code + "m" + name + "\033[0m"
}

func writeAttr(b *bytes.Buffer, prefix string, a slog.Attr) {
	a.Value = a.Value.Resolve()
	if a.Value.Kind() == slog.KindGroup {
		next := prefix
		if a.Key != "" {
			next = joinKey(prefix, a.Key)
		}
		for _, g := range a.Value.Group() {
			writeAttr(b, next, g)
		}
		return
	}
	key := joinKey(prefix, a.Key)
	if key == "" {
		return
	}
	b.WriteByte(' ')
	writeText(b, key)
	b.WriteByte('=')
	writeText(b, a.Value.String())
}

func joinKey(prefix, key string) string {
	if prefix == "" {
		return key
	}
	if key == "" {
		return prefix
	}
	return prefix + "." + key
}

func writeText(b *bytes.Buffer, s string) {
	if needsQuoting(s) {
		b.WriteString(strconv.Quote(s))
		return
	}
	b.WriteString(s)
}

// needsQuoting matches slog's text handler: an empty value, a space, '=',
// '"', or a character that would not survive a log collector is quoted.
func needsQuoting(s string) bool {
	if s == "" {
		return true
	}
	for _, r := range s {
		if r <= ' ' || r == '=' || r == '"' || r == utf8.RuneError || !unicode.IsPrint(r) {
			return true
		}
	}
	return false
}

// isTerminal is a variable so that a test, which has no terminal, can say yes.
var isTerminal = func(fd uintptr) bool {
	return isatty.IsTerminal(fd) || isatty.IsCygwinTerminal(fd)
}
