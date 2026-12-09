package conformance

import (
	"bufio"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"strings"
	"time"
)

func runSMTPChecks(ctx context.Context, cfg Config, smtpCfg *SMTPConfig, addResult func(CaseResult)) {
	start := time.Now()
	res := CaseResult{Name: "smtp_negative_and_mime_delivery", Profile: ProfileParse}

	dialer := net.Dialer{Timeout: 5 * time.Second}
	conn, err := dialer.DialContext(ctx, "tcp", smtpCfg.Addr)
	if err != nil {
		res.Status = "fail"
		res.Reason = fmt.Sprintf("dial SMTP %s: %v", smtpCfg.Addr, err)
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))

	r := bufio.NewReader(conn)
	expectCode := func(wantPrefix string) error {
		for {
			line, err := r.ReadString('\n')
			if err != nil {
				return err
			}
			if len(line) >= 4 && line[3] == '-' {
				continue
			}
			if !strings.HasPrefix(line, wantPrefix) {
				return fmt.Errorf("expected SMTP %s, got %q", wantPrefix, strings.TrimSpace(line))
			}
			return nil
		}
	}
	sendCmd := func(cmd, wantPrefix string) error {
		if _, err := fmt.Fprintf(conn, "%s\r\n", cmd); err != nil {
			return err
		}
		return expectCode(wantPrefix)
	}

	if err := expectCode("220"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := sendCmd("EHLO conformance.local", "250"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	// Unknown recipient must return 550
	if err := sendCmd("MAIL FROM:<sender@example.com>", "250"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := sendCmd("RCPT TO:<nonexistent-route@in.edifacthook.dev>", "550"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := sendCmd("RSET", "250"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}

	// Send MIME email with base64 EDIFACT ORDERS attachment
	from := smtpCfg.FromAddress
	if from == "" {
		from = "edi-partner@example.com"
	}
	if err := sendCmd("MAIL FROM:<"+from+">", "250"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := sendCmd("RCPT TO:<"+smtpCfg.RecipientAddress+">", "250"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := sendCmd("DATA", "354"); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}

	ediPayload := "UNA:+.? 'UNB+UNOC:3+BUYER:14+SUPPLIER:14+261209:1200+SMTP1'UNH+1+ORDERS:D:96A:UN'BGM+220+PO-SMTP-1+9'DTM+137:20261209:102'LIN+1++4006381333931:EN'QTY+21:10:PCE'UNT+6+1'UNZ+1+SMTP1'"
	b64 := base64.StdEncoding.EncodeToString([]byte(ediPayload))
	mimeMsg := strings.Join([]string{
		"From: " + from,
		"To: " + smtpCfg.RecipientAddress,
		"Subject: EDIFACT ORDERS PO-SMTP-1",
		"MIME-Version: 1.0",
		"Content-Type: multipart/mixed; boundary=\"bnd123\"",
		"",
		"--bnd123",
		"Content-Type: text/plain; charset=utf-8",
		"",
		"Attached EDIFACT order.",
		"--bnd123",
		"Content-Type: application/edifact; name=\"order.edi\"",
		"Content-Transfer-Encoding: base64",
		"Content-Disposition: attachment; filename=\"order.edi\"",
		"",
		b64,
		"--bnd123--",
		".",
	}, "\r\n")
	if _, err := conn.Write([]byte(mimeMsg + "\r\n")); err != nil {
		res.Status = "fail"
		res.Reason = err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	if err := expectCode("250"); err != nil {
		res.Status = "fail"
		res.Reason = "DATA completion failed: " + err.Error()
		res.DurationMs = time.Since(start).Milliseconds()
		addResult(res)
		return
	}
	_ = sendCmd("QUIT", "221")

	if smtpCfg.WebhookChan != nil {
		select {
		case del := <-smtpCfg.WebhookChan:
			sig := del.Headers.Get("X-EdifactHook-Signature")
			if !strings.Contains(sig, "t=") || !strings.Contains(sig, "v1=") {
				res.Status = "fail"
				res.Reason = fmt.Sprintf("missing X-EdifactHook-Signature header: %q", sig)
				res.DurationMs = time.Since(start).Milliseconds()
				addResult(res)
				return
			}
			var bodyMap map[string]any
			if err := json.Unmarshal(del.Body, &bodyMap); err != nil {
				res.Status = "fail"
				res.Reason = fmt.Sprintf("invalid webhook JSON body: %v", err)
				res.DurationMs = time.Since(start).Milliseconds()
				addResult(res)
				return
			}
			res.UnitsBilled = 1
		case <-time.After(5 * time.Second):
			res.Status = "fail"
			res.Reason = "timed out waiting for SMTP webhook delivery"
			res.DurationMs = time.Since(start).Milliseconds()
			addResult(res)
			return
		}
	}

	res.Status = "pass"
	res.DurationMs = time.Since(start).Milliseconds()
	addResult(res)
}

// VerifyHMACSignature verifies an X-EdifactHook-Signature header (`t=<unix>,v1=<hex>`).
func VerifyHMACSignature(header string, body []byte, secret string) bool {
	var ts, sig string
	for _, part := range strings.Split(header, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "t=") {
			ts = strings.TrimPrefix(part, "t=")
		} else if strings.HasPrefix(part, "v1=") {
			sig = strings.TrimPrefix(part, "v1=")
		}
	}
	if ts == "" || sig == "" || secret == "" {
		return false
	}
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(ts))
	mac.Write([]byte("."))
	mac.Write(body)
	expected := hex.EncodeToString(mac.Sum(nil))
	return hmac.Equal([]byte(expected), []byte(sig))
}
