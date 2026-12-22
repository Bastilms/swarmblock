package ctl

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// safe escapes control characters, so that text from the server cannot change a terminal or break a table.
func safe(s string) string {
	var b strings.Builder
	for _, r := range s {
		if unicode.IsControl(r) {
			fmt.Fprintf(&b, `\u%04x`, r)
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

// fmtMs formats Unix milliseconds as UTC time.
func fmtMs(ms int64) string {
	return time.UnixMilli(ms).UTC().Format("2006-01-02 15:04:05")
}

// writeTable writes an aligned table; the last column is not padded.
func writeTable(w io.Writer, headers []string, rows [][]string) error {
	widths := make([]int, len(headers))
	for i, h := range headers {
		widths[i] = utf8.RuneCountInString(h)
	}
	for _, r := range rows {
		for i, c := range r {
			widths[i] = max(widths[i], utf8.RuneCountInString(c))
		}
	}
	var b strings.Builder
	line := func(cells []string) {
		var l strings.Builder
		for i, c := range cells {
			l.WriteString(c)
			if i < len(cells)-1 {
				l.WriteString(strings.Repeat(" ", widths[i]-utf8.RuneCountInString(c)+2))
			}
		}
		b.WriteString(strings.TrimRight(l.String(), " "))
		b.WriteByte('\n')
	}
	line(headers)
	for _, r := range rows {
		line(r)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// obj is a decoded JSON object. Every accessor is safe on a nil or missing value and prints "-".
type obj map[string]any

func asObj(v any) obj {
	o, _ := v.(map[string]any)
	return obj(o)
}

func (o obj) arr(k string) []any { return asArr(o[k]) }

func (o obj) sub(k string) obj { return asObj(o[k]) }

// str is the text of a value; objects and arrays are shown as compact JSON.
func (o obj) str(k string) string {
	switch v := o[k].(type) {
	case nil:
		return "-"
	case string:
		if v == "" {
			return "-"
		}
		return safe(v)
	case json.Number:
		return v.String()
	case bool:
		return strconv.FormatBool(v)
	default:
		b, err := json.Marshal(v)
		if err != nil {
			return "-"
		}
		return safe(string(b))
	}
}

// ms is a time field in Unix milliseconds.
func (o obj) ms(k string) string {
	n, ok := o[k].(json.Number)
	if !ok {
		return "-"
	}
	i, err := n.Int64()
	if err != nil {
		return "-"
	}
	return fmtMs(i)
}

// f is a number with prec decimals.
func (o obj) f(k string, prec int) string {
	n, ok := o[k].(json.Number)
	if !ok {
		return "-"
	}
	f, err := n.Float64()
	if err != nil {
		return "-"
	}
	return strconv.FormatFloat(f, 'f', prec, 64)
}

// n is an integer field, 0 if missing.
func (o obj) n(k string) int64 {
	if v, ok := o[k].(json.Number); ok {
		if i, err := v.Int64(); err == nil {
			return i
		}
	}
	return 0
}

// asArr is the array of a decoded value.
func asArr(v any) []any {
	a, _ := v.([]any)
	return a
}

// strOf is the text of one array element that is a plain value.
func strOf(x any) string { return obj{"v": x}.str("v") }

// valueRows makes one table row per plain value.
func valueRows(items []any) [][]string {
	rows := make([][]string, 0, len(items))
	for _, x := range items {
		rows = append(rows, []string{strOf(x)})
	}
	return rows
}

// rowsOf maps every object of an array to one table row.
func rowsOf(v any, f func(obj) []string) [][]string {
	a, _ := v.([]any)
	rows := make([][]string, 0, len(a))
	for _, x := range a {
		rows = append(rows, f(asObj(x)))
	}
	return rows
}

// decodeAnswer decodes a JSON answer with exact numbers; an empty answer is nil.
func decodeAnswer(raw []byte) (any, error) {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, nil
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, fmt.Errorf("invalid answer of the master: %w", err)
	}
	return v, nil
}

// writeIndented writes a raw JSON answer indented; an empty answer writes nothing.
func writeIndented(w io.Writer, raw []byte) error {
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil
	}
	var b bytes.Buffer
	if err := json.Indent(&b, raw, "", "  "); err != nil {
		return fmt.Errorf("invalid answer of the master: %w", err)
	}
	b.WriteByte('\n')
	_, err := w.Write(b.Bytes())
	return err
}

// emit prints the answer: raw JSON with --json, otherwise what human renders from it.
func (e *env) emit(raw []byte, human func(v any) error) error {
	if e.g.JSON {
		return writeIndented(e.out, raw)
	}
	v, err := decodeAnswer(raw)
	if err != nil {
		return err
	}
	return human(v)
}

// note prints a message on stderr, so that stdout stays clean for data.
func (e *env) note(format string, a ...any) {
	fmt.Fprintf(e.errw, format+"\n", a...)
}
