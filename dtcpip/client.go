// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"errors"
	"net"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

type DTCPClient struct {
	Credentials  DeviceCredentials
	SRM          SRM
	OnSRMUpdate  SRMUpdateCallback
	Timeout      time.Duration
	HTTPClient       *http.Client
	StreamHTTPClient *http.Client
	EventCh          chan<- any
}

func (c *DTCPClient) dispatchEvent(e any) {
	if c.EventCh != nil {
		select {
		case c.EventCh <- e:
		default:
		}
	}
}

func NewDTCPClient(creds DeviceCredentials, srm SRM, onSRMUpdate SRMUpdateCallback, timeout time.Duration) *DTCPClient {
	if timeout == 0 {
		timeout = 30 * time.Second
	}
	if srm.Data == nil {
		srm = EmptySRM()
	}
	return &DTCPClient{
		Credentials: creds, SRM: srm, OnSRMUpdate: onSRMUpdate, Timeout: timeout,
		HTTPClient: &http.Client{Timeout: timeout},
	}
}

func (c *DTCPClient) probeURL(target interface{}, timeRange *TimeRange) (string, *Resource) {
	switch v := target.(type) {
	case string:
		return v, nil
	case Resource:
		r := v
		return r.URL, &r
	case *Resource:
		return v.URL, v
	}
	return "", nil
}

func (c *DTCPClient) Probe(target interface{}, timeRange *TimeRange) (MediaInfo, error) {
	urlStr, res := c.probeURL(target, timeRange)
	headers := c.requestHeaders(timeRange)
	resp, mi, err := c.open("HEAD", urlStr, headers, res)
	if resp != nil {
		resp.Body.Close()
	}
	if err != nil {
		return MediaInfo{}, err
	}
	_ = mi
	// recompute? open returns mediaInfo
	return mi, nil
}

// open performs HTTP request and returns response + MediaInfo
func (c *DTCPClient) open(method, urlStr string, headers map[string]string, res *Resource) (*http.Response, MediaInfo, error) {
	req, err := http.NewRequest(method, urlStr, nil)
	if err != nil {
		return nil, MediaInfo{}, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	httpClient := c.HTTPClient
	if method == "GET" {
		if c.StreamHTTPClient != nil {
			httpClient = c.StreamHTTPClient
		} else {
			httpClient = &http.Client{Transport: c.HTTPClient.Transport}
		}
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, MediaInfo{}, fmt.Errorf("media %s request failed: %v", method, err)
	}
	if resp.StatusCode >= 400 {
		resp.Body.Close()
		return nil, MediaInfo{}, &DLNAError{PyDTCPIPError: PyDTCPIPError{Msg: fmt.Sprintf("Media %s request failed (HTTP %d).", method, resp.StatusCode)}, HTTPStatus: resp.StatusCode}
	}
	contentType, params := parseContentType(resp.Header.Get("Content-Type"))
	contentFormat := params["CONTENTFORMAT"]
	host := params["DTCP1HOST"]
	portStr := params["DTCP1PORT"]

	if contentType != "application/x-dtcp1" {
		if res == nil || !res.IsDTCP {
			resp.Body.Close()
			return nil, MediaInfo{}, NewDTCPError(fmt.Sprintf("stream not protected by DTCP-IP (Content-Type: %s)", contentType))
		}
		if resp.StatusCode != 200 && resp.StatusCode != 206 {
			resp.Body.Close()
			return nil, MediaInfo{}, &DLNAError{PyDTCPIPError: PyDTCPIPError{Msg: fmt.Sprintf("media %s did not return recording (HTTP %d)", method, resp.StatusCode)}, HTTPStatus: resp.StatusCode}
		}
		parsed, _ := url.Parse(urlStr)
		if parsed == nil || parsed.Hostname() == "" || res.DTCPHost == "" || !strings.EqualFold(res.DTCPHost, parsed.Hostname()) || res.DTCP1Port == "" {
			resp.Body.Close()
			return nil, MediaInfo{}, NewDTCPError("Resource DTCP-IP endpoint missing/invalid")
		}
		host = res.DTCPHost
		portStr = res.DTCP1Port
		if contentFormat == "" {
			contentFormat = res.ContentFormat
		}
	}
	if host == "" || portStr == "" {
		resp.Body.Close()
		return nil, MediaInfo{}, NewDTCPError("HTTP response has no valid DTCP-IP endpoint")
	}
	port := 0
	fmt.Sscan(portStr, &port)
	if port < 1 || port > 65535 {
		resp.Body.Close()
		return nil, MediaInfo{}, NewDTCPError("invalid port")
	}
	timeRangeResp := resp.Header.Get("TimeSeekRange.dlna.org")
	if _, ok := headers["TimeSeekRange.dlna.org"]; ok && timeRangeResp == "" {
		resp.Body.Close()
		return nil, MediaInfo{}, &DLNAError{PyDTCPIPError: PyDTCPIPError{Msg: "source did not return response for requested time range"}}
	}
	cl := resp.Header.Get("Content-Length")
	var contentLength *int
	if cl != "" {
		v := 0
		fmt.Sscan(cl, &v)
		contentLength = &v
	}
	cf := contentFormat
	var cfPtr *string
	if cf != "" {
		cfPtr = &cf
	}
	cf2 := resp.Header.Get("contentFeatures.dlna.org")
	var cf2Ptr *string
	if cf2 != "" {
		cf2Ptr = &cf2
	}
	tr := timeRangeResp
	var trPtr *string
	if tr != "" {
		trPtr = &tr
	}
	mi := MediaInfo{
		URL: urlStr, Host: host, Port: port, ContentType: contentType,
		ContentFormat: cfPtr, ContentFeatures: cf2Ptr, ContentLength: contentLength,
		TimeRange: trPtr, Headers: map[string]string{},
	}
	for k, v := range resp.Header {
		if len(v) > 0 {
			mi.Headers[k] = v[0]
		}
	}
	return resp, mi, nil
}

func (c *DTCPClient) requestHeaders(timeRange *TimeRange) map[string]string {
	h := map[string]string{
		"transferMode.dlna.org":  "Streaming",
		"getcontentFeatures.dlna.org": "1",
		"Accept-Encoding":        "identity",
	}
	if timeRange != nil {
		h["TimeSeekRange.dlna.org"] = timeRange.ToHeader()
	}
	return h
}

func parseContentType(ct string) (string, map[string]string) {
	params := map[string]string{}
	parts := strings.Split(ct, ";")
	main := strings.TrimSpace(parts[0])
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		kv := strings.SplitN(p, "=", 2)
		if len(kv) == 2 {
			key := strings.TrimSpace(kv[0])
			val := strings.Trim(strings.TrimSpace(kv[1]), "\"")
			params[strings.ToUpper(key)] = val
		}
	}
	// normalize keys to as-is? Python keeps case. We'll keep original case but also maybe upper. Let's keep original case for DTCP1HOST etc.
	// Re-parse preserving case: redo with original key case (already).
	return main, params
}

// Stream implements streaming.
func (c *DTCPClient) Stream(target interface{}, onData func([]byte) error, timeRange *TimeRange, onEvent func(any)) (int, error) {
	urlStr, res := c.probeURL(target, timeRange)
	var cleartextSize *int
	if res != nil {
		cleartextSize = res.CleartextSize
	}
	transferID := newID()
	mi, err := c.Probe(target, timeRange)
	if err != nil {
		return 0, err
	}
	if onEvent != nil {
		onEvent(map[string]any{"type": "media_info_received", "media_info": mi})
	}
	// authenticate
	reader, err := OpenAKEConnection(mi.Host, mi.Port, c.Timeout)
	writer := reader // placeholder
	if err != nil {
		return 0, err
	}
	result, err := Authenticate(reader, c.Credentials, c.SRM, false, transferID, mi.Host, mi.Port, c.Timeout, c.OnSRMUpdate, func(e any) { if onEvent != nil { onEvent(e) } })
	if err != nil {
		writer.Close()
		return 0, err
	}
	writer.Close()
	c.SRM = result.SRM
	exchangeKey := result.ExchangeKey

	headers := c.requestHeaders(timeRange)
	resp, receivedInfo, err := c.open("GET", urlStr, headers, res)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if onEvent != nil {
		onEvent(map[string]any{"type": "media_info_received", "media_info": receivedInfo, "method": "GET"})
	}
	if strings.ToLower(receivedInfo.Host) != strings.ToLower(mi.Host) || receivedInfo.Port != mi.Port {
		return 0, NewDTCPError("HEAD and GET specify different endpoints")
	}
	var totalContent *int
	if timeRange == nil {
		totalContent = cleartextSize
	}
	if onEvent != nil {
		onEvent(map[string]any{"type": "transfer_started", "total_http_bytes": receivedInfo.ContentLength, "total_content_bytes": totalContent})
	}

	httpBytes := 0
	contentBytes := 0
	isFirst := true
	// read packets from resp.Body
	err = ReadPackets(resp.Body, func(pkt ProtectedPacket) error {
		if isFirst {
			if onEvent != nil {
				onEvent(map[string]any{"type": "transfer_protection_observed", "encryption_mode": pkt.EncryptionMode()})
			}
			isFirst = false
		}
		if pkt.ExchangeKeyLabel() != exchangeKey.Label {
			// reauthenticate
			conn2, err := OpenAKEConnection(mi.Host, mi.Port, c.Timeout)
			if err != nil {
				return err
			}
			res2, err := Authenticate(conn2, c.Credentials, c.SRM, false, transferID, mi.Host, mi.Port, c.Timeout, c.OnSRMUpdate, func(e any) { if onEvent != nil { onEvent(e) } })
			conn2.Close()
			if err != nil {
				return err
			}
			c.SRM = res2.SRM
			exchangeKey = res2.ExchangeKey
			if pkt.ExchangeKeyLabel() != exchangeKey.Label {
				return NewDTCPError("exchange key label still mismatch after reauth")
			}
		}
		ct, err := DecryptPacket(pkt, exchangeKey.Value)
		if err != nil {
			return err
		}
		httpBytes += len(pkt.WireBytes)
		contentBytes += len(ct)
		if len(ct) > 0 {
			if err := onData(ct); err != nil {
				return err
			}
		}
		if onEvent != nil {
			onEvent(map[string]any{"type": "transfer_progressed", "http_bytes": httpBytes, "content_bytes": contentBytes, "written_bytes": contentBytes})
		}
		return nil
	})
	if err != nil {
		return contentBytes, err
	}
	if onEvent != nil {
		onEvent(map[string]any{"type": "transfer_received", "http_bytes": httpBytes, "content_bytes": contentBytes})
	}
	return contentBytes, nil
}

// Move implements GET Move.
func (c *DTCPClient) Move(target interface{}, sink Sink, onResumeState func(*MoveResumeState) error, onEvent func(any), reconnectWithoutAuth bool, finalizeDelay time.Duration) (int, error) {
	urlStr, res := c.probeURL(target, timeRangeNil())
	_ = urlStr
	_ = res
	// Use probe for media info
	mi, err := c.Probe(target, nil)
	if err != nil {
		return 0, err
	}
	transferID := newID()
	if onEvent != nil {
		onEvent(map[string]any{"type": "media_info_received", "media_info": mi})
	}
	reader, err := OpenAKEConnection(mi.Host, mi.Port, c.Timeout)
	writer := reader // placeholder
	if err != nil {
		return 0, err
	}
	result, err := Authenticate(reader, c.Credentials, c.SRM, true, transferID, mi.Host, mi.Port, c.Timeout, c.OnSRMUpdate, func(e any) { if onEvent != nil { onEvent(e) } })
	if err != nil {
		writer.Close()
		reader.Close()
		return 0, err
	}
	// keep connection for move transaction
	conn := reader
	// writer close? Keep conn open
	_ = writer
	c.SRM = result.SRM

	connect := c.moveControlConnector(mi.Host, mi.Port, transferID, onEvent, reconnectWithoutAuth)
	mt := NewMoveTransaction(mi.Host, mi.Port, result.ExchangeKey, transferID, c.Timeout, conn, connect, func(e any) { if onEvent != nil { onEvent(e) } }, reconnectWithoutAuth)

	// request headers
	headers := c.requestHeaders(nil)
	headers["BLKMove.dtcp.com"] = fmt.Sprintf("%02X", mt.ExchangeKey.Label)
	// background transfer support check
	if c.supportsBackground(mi) {
		headers["transferMode.dlna.org"] = "Background"
	}

	resp, receivedInfo, err := c.open("GET", func() string {
		u, _ := c.probeURL(target, nil)
		return u
	}(), headers, res)
	if err != nil {
		mt.Close()
		return 0, err
	}
	defer resp.Body.Close()
	if onEvent != nil {
		onEvent(map[string]any{"type": "media_info_received", "media_info": receivedInfo, "method": "GET"})
	}
	if receivedInfo.Host != mi.Host || receivedInfo.Port != mi.Port {
		mt.Close()
		return 0, NewDTCPError("HEAD and GET specify different endpoints")
	}
	isChunked := strings.Contains(strings.ToLower(resp.Header.Get("Transfer-Encoding")), "chunked")
	isEndDetectable := receivedInfo.ContentLength != nil || isChunked
	cleartextSize := 0
	if res != nil && res.CleartextSize != nil {
		cleartextSize = *res.CleartextSize
	}
	if !isEndDetectable && res == nil {
		mt.Close()
		return 0, NewDTCPError("source did not report body length")
	}
	if onEvent != nil {
		onEvent(map[string]any{"type": "transfer_started", "total_http_bytes": receivedInfo.ContentLength, "total_content_bytes": cleartextSize})
	}

	// receive body
	httpBytes := 0
	isFirst := true
	err = ReadPackets(resp.Body, func(pkt ProtectedPacket) error {
		if isFirst {
			if onEvent != nil {
				onEvent(map[string]any{"type": "transfer_protection_observed", "encryption_mode": pkt.EncryptionMode()})
			}
			isFirst = false
		}
		ct, err := mt.Decrypt(pkt)
		if err != nil {
			return err
		}
		httpBytes += len(pkt.WireBytes)
		if len(ct) > 0 {
			if err := sink.Write(ct); err != nil {
				return err
			}
			mt.WrittenBytes += len(ct)
		}
		if onEvent != nil {
			onEvent(map[string]any{"type": "transfer_progressed", "http_bytes": httpBytes, "content_bytes": mt.WrittenBytes, "written_bytes": mt.WrittenBytes})
		}
		return nil
	})
	if err != nil {
		abortMove(mt, sink, onEvent)
		mt.Close()
		return mt.WrittenBytes, err
	}
	if receivedInfo.ContentLength != nil && httpBytes != *receivedInfo.ContentLength {
		err := NewDTCPError(fmt.Sprintf("Move body ended early (%d / %d bytes)", httpBytes, *receivedInfo.ContentLength))
		abortMove(mt, sink, onEvent)
		mt.Close()
		return mt.WrittenBytes, err
	}
	if !isEndDetectable && cleartextSize > 0 && mt.WrittenBytes != cleartextSize {
		err := NewDTCPError(fmt.Sprintf("Move body ended early (decrypted %d / %d)", mt.WrittenBytes, cleartextSize))
		abortMove(mt, sink, onEvent)
		mt.Close()
		return mt.WrittenBytes, err
	}
	if mt.WrittenBytes == 0 {
		err := NewDTCPError("source sent no recording data")
		abortMove(mt, sink, onEvent)
		mt.Close()
		return 0, err
	}
	mt.HasReceivedAll = true
	if onEvent != nil {
		onEvent(map[string]any{"type": "transfer_received", "http_bytes": httpBytes, "content_bytes": mt.WrittenBytes})
	}

	// finish move
	if err := finishMove(mt, sink, onResumeState, onEvent, finalizeDelay); err != nil {
		abortMove(mt, sink, onEvent)
		mt.Close()
		return mt.WrittenBytes, err
	}
	mt.Close()
	return mt.WrittenBytes, nil
}

func (c *DTCPClient) ResumeMove(rs MoveResumeState, sink Sink, onResumeState func(*MoveResumeState) error, onEvent func(any), reconnectOverride *bool) (int, error) {
	if reconnectOverride != nil {
		rs.ReconnectWithoutAuthentication = *reconnectOverride
	}
	transferID := newID()
	connect := c.moveControlConnector(rs.Host, rs.Port, transferID, onEvent, rs.ReconnectWithoutAuthentication)
	mt := MoveTransactionFromResumeState(rs, transferID, c.Timeout, connect, func(e any) { if onEvent != nil { onEvent(e) } })
	// ensure connect uses reauth policy
	_ = mt
	if err := finishMove(mt, sink, func(s *MoveResumeState) error {
		if onResumeState != nil {
			return onResumeState(s)
		}
		return nil
	}, onEvent, 0); err != nil {
		abortMove(mt, sink, onEvent)
		mt.Close()
		return mt.WrittenBytes, err
	}
	mt.Close()
	return mt.WrittenBytes, nil
}

func (c *DTCPClient) moveControlConnector(host string, port int, transferID string, onEvent func(any), reconnectWithoutAuth bool) MoveControlConnector {
	return func() (net.Conn, error) {
		conn, err := OpenAKEConnection(host, port, c.Timeout)
		if err != nil {
			return nil, err
		}
		if !reconnectWithoutAuth {
			res, err := Authenticate(conn, c.Credentials, c.SRM, false, transferID, host, port, c.Timeout, c.OnSRMUpdate, func(e any) { if onEvent != nil { onEvent(e) } })
			if err != nil {
				conn.Close()
				return nil, err
			}
			c.SRM = res.SRM
		}
		return conn, nil
	}
}

func (c *DTCPClient) supportsBackground(mi MediaInfo) bool {
	if mi.ContentFeatures == nil {
		return false
	}
	for _, f := range strings.Split(*mi.ContentFeatures, ";") {
		if !strings.HasPrefix(f, "DLNA.ORG_FLAGS=") {
			continue
		}
		primary := f[len("DLNA.ORG_FLAGS="):]
		if len(primary) > 8 {
			primary = primary[:8]
		}
		v, err := strconv.ParseUint(primary, 16, 32)
		if err != nil {
			return false
		}
		return uint32(v)&0x00400000 != 0
	}
	return false
}

func timeRangeNil() *TimeRange { return nil }

func newID() string {
	return fmt.Sprintf("%d", time.Now().UnixNano())
}

func finishMove(mt *MoveTransaction, sink Sink, onResumeState func(*MoveResumeState) error, onEvent func(any), finalizeDelay time.Duration) error {
	save := func(rs *MoveResumeState) error {
		if onResumeState != nil {
			return onResumeState(rs)
		}
		return nil
	}
	if mt.State == "receiving" || mt.State == "finalizing" {
		if sink == nil {
			return NewDTCPError("Move requiring finalization needs sink")
		}
	}
	if mt.State == "receiving" && sink != nil {
		if err := sink.Persist(); err != nil {
			return err
		}
		if onEvent != nil {
			onEvent(map[string]any{"type": "sink_persisted", "written_bytes": mt.WrittenBytes})
		}
		if finalizeDelay > 0 {
			time.Sleep(finalizeDelay)
		}
	}
	if mt.State == "receiving" || mt.State == "finalizing" {
		rs, err := mt.ResumeState()
		if err != nil {
			return err
		}
		if err := save(&rs); err != nil {
			return err
		}
		if err := mt.Finalize(); err != nil {
			var mcre *MoveCommitmentRejectedError
			if errors.As(err, &mcre) {
				save(nil)
			}
			return err
		}
		rs2, err := mt.ResumeState()
		if err != nil {
			return err
		}
		if err := save(&rs2); err != nil {
			return err
		}
	}
	if sink != nil {
		if err := sink.Commit(); err != nil {
			return err
		}
	}
	if err := mt.Complete(); err != nil {
		return err
	}
	save(nil)
	return nil
}

func abortMove(mt *MoveTransaction, sink Sink, onEvent func(any)) {
	if mt.State == "receiving" {
		mt.Cancel()
		if sink != nil {
			sink.Discard()
		}
	} else if mt.State == "finalizing" || mt.State == "finalized" {
		if onEvent != nil {
			onEvent(map[string]any{"type": "move_resume_required", "state": mt.State})
		}
	} else if mt.State == "rejected" {
		// may be committed
		if onEvent != nil {
			onEvent(map[string]any{"type": "move_finalize_rejected", "may_be_committed": mt.isFinalizeUnknown})
		}
		if !mt.isFinalizeUnknown && sink != nil {
			sink.Discard()
		}
	}
}
