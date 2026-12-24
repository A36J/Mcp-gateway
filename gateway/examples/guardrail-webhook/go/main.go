// Example custom guardrail for the gateway (guardrail.v1), standard library
// only. Configuration comes from this service's own environment:
//
//	GUARDRAIL_SIGNING_SECRET  shared secret; unsigned or stale requests get 401
//	GUARDRAIL_BLOCKED_WORDS   comma-separated words that block the request
//	GUARDRAIL_ADDR            listen address (default 127.0.0.1:8788)
//
// The policy: a blocked word blocks; email addresses are redacted. Replace
// evaluate with your own logic.
package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"
)

type part struct {
	Path string  `json:"path"`
	Type string  `json:"type"`
	Text *string `json:"text,omitempty"`
	// Arguments of a tool_call part. Spans can't redact inside them: block,
	// or return a replacement for the part (action "transform").
	Arguments json.RawMessage `json:"arguments,omitempty"`
	Parts     []part          `json:"parts,omitempty"`
}

type message struct {
	Role  string `json:"role"`
	Parts []part `json:"parts"`
}

type payload struct {
	Phase string `json:"phase"`
	LLM   *struct {
		System   []part    `json:"system"`
		Messages []message `json:"messages"`
	} `json:"llm"`
	Response *struct {
		Message message `json:"message"`
	} `json:"response"`
	MCP *struct {
		Arguments json.RawMessage `json:"arguments"`
		Result    *struct {
			Parts []part `json:"parts"`
		} `json:"result"`
	} `json:"mcp"`
}

type span struct {
	Path       string `json:"path"`
	Start      int    `json:"start"` // code points
	End        int    `json:"end"`
	EntityType string `json:"entity_type"`
	Action     string `json:"action"`
}

type verdict struct {
	Version     string   `json:"version"`
	Action      string   `json:"action"`
	Reason      string   `json:"reason,omitempty"`
	EntityTypes []string `json:"entity_types,omitempty"`
	Spans       []span   `json:"spans,omitempty"`
}

var email = regexp.MustCompile(`[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}`)

func texts(ps []part, out map[string]string) {
	for _, p := range ps {
		if p.Text != nil && (p.Type == "text" || p.Type == "refusal" || p.Type == "reasoning") {
			out[p.Path] = *p.Text
		}
		texts(p.Parts, out)
	}
}

// calls collects the arguments of tool calls.
func calls(ps []part) string {
	var b strings.Builder
	for _, p := range ps {
		if p.Type == "tool_call" {
			b.Write(p.Arguments)
			if p.Text != nil {
				b.WriteString(*p.Text)
			}
			b.WriteByte('\n')
		}
		b.WriteString(calls(p.Parts))
	}
	return b.String()
}

func evaluate(p payload, blocked []string) verdict {
	all, args := map[string]string{}, ""
	if p.LLM != nil && p.Response == nil { // behind an answer it is only context
		texts(p.LLM.System, all)
		for _, m := range p.LLM.Messages {
			texts(m.Parts, all)
			args += calls(m.Parts)
		}
	}
	if p.Response != nil {
		texts(p.Response.Message.Parts, all)
		args += calls(p.Response.Message.Parts)
	}
	if p.MCP != nil && p.MCP.Result != nil {
		texts(p.MCP.Result.Parts, all)
	}
	if p.Phase == "mcp-input" && p.MCP != nil {
		args += string(p.MCP.Arguments)
	}
	for _, w := range blocked {
		if strings.Contains(strings.ToLower(args), w) {
			return verdict{Version: "v1", Action: "block", Reason: "A tool call contains blocked content."}
		}
	}
	if email.MatchString(args) {
		return verdict{Version: "v1", Action: "block", Reason: "A tool call contains an email address."}
	}
	var spans []span
	for path, t := range all {
		low := strings.ToLower(t)
		for _, w := range blocked {
			if strings.Contains(low, w) {
				return verdict{Version: "v1", Action: "block", Reason: "This request mentions a blocked topic."}
			}
		}
		for _, m := range email.FindAllStringIndex(t, -1) {
			// Offsets are code points, not bytes.
			spans = append(spans, span{Path: path, Start: utf8.RuneCountInString(t[:m[0]]), End: utf8.RuneCountInString(t[:m[1]]),
				EntityType: "EMAIL", Action: "redact"})
		}
	}
	if len(spans) > 0 {
		return verdict{Version: "v1", Action: "redact", EntityTypes: []string{"EMAIL"}, Spans: spans}
	}
	return verdict{Version: "v1", Action: "allow"}
}

func signatureOK(secret, header string, body []byte) bool {
	if secret == "" {
		return true
	}
	var ts, sig string
	for _, kv := range strings.Split(header, ",") {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case "t":
			ts = v
		case "v1":
			sig = v
		}
	}
	t, err := strconv.ParseInt(ts, 10, 64)
	if err != nil || time.Since(time.Unix(t, 0)).Abs() > 5*time.Minute {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts + "."))
	mac.Write(body)
	return hmac.Equal([]byte(hex.EncodeToString(mac.Sum(nil))), []byte(sig))
}

func main() {
	secret := os.Getenv("GUARDRAIL_SIGNING_SECRET")
	var blocked []string
	for _, w := range strings.Split(os.Getenv("GUARDRAIL_BLOCKED_WORDS"), ",") {
		if w = strings.ToLower(strings.TrimSpace(w)); w != "" {
			blocked = append(blocked, w)
		}
	}
	addr := os.Getenv("GUARDRAIL_ADDR")
	if addr == "" {
		addr = "127.0.0.1:8788"
	}
	http.HandleFunc("POST /", func(w http.ResponseWriter, r *http.Request) {
		body, err := io.ReadAll(io.LimitReader(r.Body, 4<<20))
		if err != nil || !signatureOK(secret, r.Header.Get("X-Gateway-Signature"), body) {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		var p payload
		if json.Unmarshal(body, &p) != nil {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(evaluate(p, blocked))
	})
	log.Printf("guardrail example listening on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
