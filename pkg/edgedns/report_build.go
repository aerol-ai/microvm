package edgedns

import (
	"strings"
	"unicode/utf8"
)

// NewDNSState is a report's DNS part made from a Kubernetes condition (the
// operator's EdgeDNS), in the form Check takes: a status other than True,
// False or Unknown becomes Unknown; the reason keeps only its letters and
// digits, at most maxReportReason of them; the message has each control or
// format character as a space and is cut, at a rune, to maxReportMessage
// bytes.
func NewDNSState(status, reason, message string) DNSState {
	switch status {
	case DNSStatusTrue, DNSStatusFalse, DNSStatusUnknown:
	default:
		status = DNSStatusUnknown
	}
	reason = strings.Map(func(r rune) rune {
		if notReasonRune(r) {
			return -1
		}
		return r
	}, reason)
	if len(reason) > maxReportReason {
		reason = reason[:maxReportReason] // letters and digits only: one byte each
	}
	message = strings.Map(func(r rune) rune {
		if notMessageRune(r) {
			return ' '
		}
		return r
	}, strings.ToValidUTF8(message, ""))
	if len(message) > maxReportMessage {
		message = message[:maxReportMessage]
		for !utf8.ValidString(message) {
			message = message[:len(message)-1]
		}
	}
	return DNSState{Status: status, Reason: reason, Message: message}
}
