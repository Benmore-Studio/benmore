//go:build !cli

package main

import (
	"crypto/tls"
	"errors"
	"log"
	"net"
	"net/smtp"
	"net/textproto"
	"time"
)

// deliverSMTP sends one message, as smtp.SendMail does, and tells apart the
// failures a caller may repeat: the server could not be reached, went away
// before the message was sent, or answered 4xx. Once it has taken the message
// the send is done: a connection lost on the way out is not a failure, and one
// lost while the message was being taken is not marked as repeatable, because
// the server may have kept it.
func deliverSMTP(addr string, auth smtp.Auth, from string, to []string, message []byte) error {
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		return err
	}
	conn, err := net.DialTimeout("tcp", addr, 30*time.Second)
	if err != nil {
		return flowOutboundTransportError(err)
	}
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return smtpFailure(err, false)
	}
	defer c.Close()
	if ok, _ := c.Extension("STARTTLS"); ok {
		if err := c.StartTLS(&tls.Config{ServerName: host}); err != nil {
			return smtpFailure(err, false)
		}
	}
	if auth != nil {
		if ok, _ := c.Extension("AUTH"); !ok {
			return errors.New("smtp: server doesn't support AUTH")
		}
		if err := c.Auth(auth); err != nil {
			return smtpFailure(err, false)
		}
	}
	if err := c.Mail(from); err != nil {
		return smtpFailure(err, false)
	}
	for _, recipient := range to {
		if err := c.Rcpt(recipient); err != nil {
			return smtpFailure(err, false)
		}
	}
	w, err := c.Data()
	if err != nil {
		return smtpFailure(err, false)
	}
	if _, err := w.Write(message); err != nil {
		return smtpFailure(err, true)
	}
	if err := w.Close(); err != nil {
		return smtpFailure(err, true)
	}
	if err := c.Quit(); err != nil {
		log.Printf("EMAIL accepted by the server, which then closed the connection: %s", err)
	}
	return nil
}

// smtpFailure marks a send as repeatable when the server's answer says so
// (4xx), or when the connection failed before any of the message was sent.
func smtpFailure(err error, sending bool) error {
	var reply *textproto.Error
	if errors.As(err, &reply) {
		if reply.Code >= 400 && reply.Code < 500 {
			return flowTransientError{err}
		}
		return err
	}
	if sending {
		return err
	}
	return flowOutboundTransportError(err)
}
