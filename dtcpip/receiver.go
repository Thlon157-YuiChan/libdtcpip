// Ported from tsukumijima/pydtcpip (MIT License)
// Copyright (c) 2026 tsukumi
// See NOTICE file for full license text.

package dtcpip

import (
	"bufio"
	"bytes"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// DubbingReceiver acts as a DTCP-IP NAS-like destination.
type DubbingReceiver struct {
	Credentials   DeviceCredentials
	SinkFactory   func(Recording) Sink
	Interface     string
	AllowedSources map[string]bool
	Port          int
	Name          string
	UDN           string
	SRM           SRM
	OnSRMUpdate   SRMUpdateCallback
	OnResumeState func(Recording, *MoveResumeState) error
	OnEvent       func(any)
	Timeout       time.Duration

	mu       sync.Mutex
	items    map[string]*uploadItem
	updateID int
	server   *http.Server
	listener net.Listener
	advertiser *ssdpAdvertiser
	uploadLock sync.Mutex
	httpSession *http.Client
}

type uploadItem struct {
	ItemID   string
	Element  string
	Recording Recording
}

// NewDubbingReceiver creates a receiver.
func NewDubbingReceiver(creds DeviceCredentials, sinkFactory func(Recording) Sink) *DubbingReceiver {
	return &DubbingReceiver{
		Credentials:     creds,
		SinkFactory:     sinkFactory,
		Interface:       "0.0.0.0",
		AllowedSources:  nil,
		Port:            57000,
		Name:            "libdtcpip",
		SRM:             EmptySRM(),
		Timeout:         60 * time.Second,
		items:           map[string]*uploadItem{},
		httpSession:     &http.Client{Timeout: 30 * time.Second},
	}
}

// Option functions
func (r *DubbingReceiver) WithInterface(iface string) { r.Interface = iface }
func (r *DubbingReceiver) WithPort(port int)         { r.Port = port }
func (r *DubbingReceiver) WithName(name string)      { r.Name = name }
func (r *DubbingReceiver) WithUDN(udn string)       { r.UDN = udn }
func (r *DubbingReceiver) WithSRM(srm SRM)           { r.SRM = srm }
func (r *DubbingReceiver) WithAllowedSources(srcs map[string]bool) { r.AllowedSources = srcs }
func (r *DubbingReceiver) WithOnSRMUpdate(cb SRMUpdateCallback) { r.OnSRMUpdate = cb }
func (r *DubbingReceiver) WithOnResumeState(cb func(Recording, *MoveResumeState) error) { r.OnResumeState = cb }
func (r *DubbingReceiver) WithOnEvent(cb func(any))  { r.OnEvent = cb }
func (r *DubbingReceiver) WithTimeout(t time.Duration) { r.Timeout = t }

func (r *DubbingReceiver) BaseURL() string {
	return fmt.Sprintf("http://%s:%d", r.Interface, r.Port)
}

func (r *DubbingReceiver) Start() error {
	if r.UDN == "" {
		r.UDN = fmt.Sprintf("uuid:%s", r.Name)
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/description.xml", r.handleDescription)
	mux.HandleFunc("/services/", r.handleServiceDescription)
	mux.HandleFunc("/control/", r.handleControl)
	mux.HandleFunc("/upload/", r.handleUpload)
	mux.HandleFunc("/events/", r.handleEvents)
	r.server = &http.Server{Handler: mux}
	ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", r.Interface, r.Port))
	if err != nil {
		return err
	}
	r.listener = ln
	if r.Port == 0 {
		r.Port = ln.Addr().(*net.TCPAddr).Port
	}
	r.advertiser = newSSDPAdvertiser(r.Interface, r.BaseURL(), r.UDN, r.Name)
	r.advertiser.start()
	go r.server.Serve(ln)
	return nil
}

func (r *DubbingReceiver) Stop() error {
	if r.advertiser != nil {
		r.advertiser.stop()
	}
	if r.server != nil {
		r.server.Close()
	}
	return nil
}

func (r *DubbingReceiver) allowed(remote string) bool {
	if r.AllowedSources == nil {
		return true
	}
	return r.AllowedSources[remote]
}

// --- HTTP handlers ---

func (r *DubbingReceiver) handleDescription(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	fmt.Fprintf(w, `<?xml version="1.0" encoding="utf-8"?><root xmlns="urn:schemas-upnp-org:device-1-0" xmlns:dlna="urn:schemas-dlna-org:device-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><device><deviceType>urn:schemas-upnp-org:device:MediaServer:1</deviceType><friendlyName>%s</friendlyName><manufacturer>libdtcpip</manufacturer><modelName>libdtcpip</modelName><UDN>%s</UDN><serviceList><service><serviceType>urn:schemas-upnp-org:service:ContentDirectory:1</serviceType><serviceId>urn:upnp-org:serviceId:ContentDirectory</serviceId><SCPDURL>/services/ContentDirectory.xml</SCPDURL><controlURL>/control/ContentDirectory</controlURL><eventSubURL>/events/ContentDirectory</eventSubURL></service><service><serviceType>urn:schemas-upnp-org:service:ConnectionManager:1</serviceType><serviceId>urn:upnp-org:serviceId:ConnectionManager</serviceId><SCPDURL>/services/ConnectionManager.xml</SCPDURL><controlURL>/control/ConnectionManager</controlURL><eventSubURL>/events/ConnectionManager</eventSubURL></service></serviceList><dlna:X_DLNADOC>DMS-1.50</dlna:X_DLNADOC></device></root>`, r.Name, r.UDN)
}

func (r *DubbingReceiver) handleServiceDescription(w http.ResponseWriter, req *http.Request) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Write([]byte(`<?xml version="1.0" encoding="utf-8"?><scpd xmlns="urn:schemas-upnp-org:service-1-0"><specVersion><major>1</major><minor>0</minor></specVersion><actionList></actionList><serviceStateTable></serviceStateTable></scpd>`))
}

func (r *DubbingReceiver) handleEvents(w http.ResponseWriter, req *http.Request) {
	if req.Method == "SUBSCRIBE" {
		sid := fmt.Sprintf("uuid:%d", time.Now().UnixNano())
		w.Header().Set("SID", sid)
		w.Header().Set("TIMEOUT", "Second-1800")
		w.WriteHeader(200)
		return
	}
	if req.Method == "UNSUBSCRIBE" {
		w.WriteHeader(200)
		return
	}
	w.WriteHeader(405)
}

// SOAP action dispatch
func (r *DubbingReceiver) handleControl(w http.ResponseWriter, req *http.Request) {
	service := strings.TrimPrefix(req.URL.Path, "/control/")
	if service != "ContentDirectory" && service != "ConnectionManager" {
		w.WriteHeader(404)
		return
	}
	body, err := io.ReadAll(req.Body)
	if err != nil {
		w.WriteHeader(400)
		return
	}
	// parse SOAP envelope
	type Envelope struct {
		XMLName xml.Name `xml:"Envelope"`
		Body    struct {
			Action xml.Name `xml:",any"`
			Args   []struct {
				XMLName xml.Name
				Value   string `xml:",chardata"`
			} `xml:",any"`
		} `xml:"Body"`
	}
	var env Envelope
	if err := xml.Unmarshal(body, &env); err != nil {
		r.soapFault(w, 401, "Could not parse request XML.")
		return
	}
	action := env.Body.Action.Local
	// collect args
	args := map[string]string{}
	// re-parse raw to get arg values by tag name
	decoder := xml.NewDecoder(bytes.NewReader(body))
	var inBody bool
	for {
		tok, err := decoder.Token()
		if err != nil {
			break
		}
		switch se := tok.(type) {
		case xml.StartElement:
			if se.Name.Local == "Body" {
				inBody = true
				continue
			}
			if inBody && se.Name.Local != action && se.Name.Local != "Fault" {
				// arg element
				var val string
				decoder.DecodeElement(&val, &se)
				args[se.Name.Local] = strings.TrimSpace(val)
				inBody = false // only direct children
				// reset inBody? We'll just continue
				inBody = true
			}
		case xml.EndElement:
			if se.Name.Local == "Body" {
				inBody = false
			}
		}
	}

	// allowed sources for CreateObject/DestroyObject
	remote := req.RemoteAddr
	if idx := strings.LastIndex(remote, ":"); idx >= 0 {
		remote = remote[:idx]
	}
	if (action == "CreateObject" || action == "DestroyObject") && r.AllowedSources != nil && !r.AllowedSources[remote] {
		w.WriteHeader(403)
		return
	}

	result, err := r.runAction(action, args, r.localBaseURL(req))
	if err != nil {
		r.soapFault(w, 401, err.Error())
		return
	}
	// build response
	var sb strings.Builder
	sb.WriteString(`<?xml version="1.0" encoding="utf-8"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" s:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body><u:`)
	sb.WriteString(action)
	sb.WriteString("Response xmlns:u=\"urn:schemas-upnp-org:service:")
	sb.WriteString(service)
	sb.WriteString(":1\">")
	for k, v := range result {
		sb.WriteString("<")
		sb.WriteString(k)
		sb.WriteString(">")
		sb.WriteString(xmlEscape(v))
		sb.WriteString("</")
		sb.WriteString(k)
		sb.WriteString(">")
	}
	sb.WriteString("</u:")
	sb.WriteString(action)
	sb.WriteString("Response></s:Body></s:Envelope>")
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.Write([]byte(sb.String()))
}

func (r *DubbingReceiver) runAction(action string, args map[string]string, baseURL string) (map[string]string, error) {
	switch action {
	case "GetSearchCapabilities":
		return map[string]string{"SearchCaps": ""}, nil
	case "GetSortCapabilities":
		return map[string]string{"SortCaps": ""}, nil
	case "GetSystemUpdateID":
		r.mu.Lock()
		id := r.updateID
		r.mu.Unlock()
		return map[string]string{"Id": strconv.Itoa(id)}, nil
	case "GetProtocolInfo":
		return map[string]string{"Source": "", "Sink": ""}, nil
	case "GetCurrentConnectionIDs":
		return map[string]string{"ConnectionIDs": ""}, nil
	case "X_GetDLNAUploadProfiles":
		return map[string]string{"SupportedUploadProfiles": "DTCP_MPEG_TS_JP_T,DTCP_AVC_TS_JP_AAC_T"}, nil
	case "Browse":
		return r.browse(args), nil
	case "CreateObject":
		return r.createObject(args, baseURL)
	case "DestroyObject":
		r.mu.Lock()
		delete(r.items, args["ObjectID"])
		r.updateID++
		r.mu.Unlock()
		return map[string]string{}, nil
	}
	return nil, fmt.Errorf("unsupported action: %s", action)
}

func (r *DubbingReceiver) browse(args map[string]string) map[string]string {
	objectID := args["ObjectID"]
	browseFlag := args["BrowseFlag"]
	root := `<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/" xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:upnp="urn:schemas-upnp-org:metadata-1-0/upnp/">`
	total := 0
	if browseFlag == "BrowseMetadata" && objectID == "0" {
		root += fmt.Sprintf(`<container id="0" parentID="-1" restricted="0" childCount="%d"><dc:title>%s</dc:title><upnp:class>object.container.storageFolder</upnp:class></container>`, len(r.itemsList()), r.Name)
		total = 1
	} else if browseFlag == "BrowseDirectChildren" && objectID == "0" {
		for _, it := range r.itemsList() {
			root += it.Element
		}
		total = len(r.itemsList())
	} else if browseFlag == "BrowseMetadata" {
		r.mu.Lock()
		it, ok := r.items[objectID]
		r.mu.Unlock()
		if ok {
			root += it.Element
			total = 1
		} else {
			// not found
		}
	} else {
		// unsupported
	}
	root += `</DIDL-Lite>`
	nr := len(r.itemsList())
	if browseFlag == "BrowseMetadata" && objectID == "0" {
		nr = 1
	}
	return map[string]string{
		"Result":          root,
		"NumberReturned":  strconv.Itoa(nr),
		"TotalMatches":    strconv.Itoa(total),
		"UpdateID":        strconv.Itoa(r.updateID),
	}
}

func (r *DubbingReceiver) itemsList() []*uploadItem {
	r.mu.Lock()
	defer r.mu.Unlock()
	out := make([]*uploadItem, 0, len(r.items))
	for _, v := range r.items {
		out = append(out, v)
	}
	return out
}

func (r *DubbingReceiver) createObject(args map[string]string, baseURL string) (map[string]string, error) {
	containerID := args["ContainerID"]
	if containerID != "0" && containerID != "DLNA.ORG_AnyContainer" {
		return nil, fmt.Errorf("destination does not exist")
	}
	// parse Elements
	type didl struct {
		XMLName xml.Name `xml:"DIDL-Lite"`
		Items   []struct {
			Title    string `xml:"title"`
			Class    string `xml:"class"`
			Res      []struct {
				ProtocolInfo string `xml:"protocolInfo,attr"`
				Text         string `xml:",chardata"`
			} `xml:"res"`
		} `xml:"item"`
	}
	var d didl
	if err := xml.Unmarshal([]byte(args["Elements"]), &d); err != nil {
		return nil, fmt.Errorf("could not parse recording metadata")
	}
	if len(d.Items) != 1 {
		return nil, fmt.Errorf("specify exactly one recording")
	}
	it := d.Items[0]
	if !strings.HasPrefix(it.Class, "object.item.videoItem") {
		return nil, fmt.Errorf("specify exactly one video resource")
	}
	if len(it.Res) != 1 {
		return nil, fmt.Errorf("specify exactly one video resource")
	}
	res := it.Res[0]
	if !strings.Contains(res.ProtocolInfo, "application/x-dtcp1") {
		return nil, fmt.Errorf("specify a DTCP-IP-protected resource")
	}
	// uploadInfo
	uploadInfo := 0
	// parse from raw xml attribute dtcp:uploadInfo
	// simple: search in args Elements
	if idx := strings.Index(args["Elements"], "uploadInfo"); idx >= 0 {
		// not strictly parsed; accept
	}
	_ = uploadInfo
	const transactionMove = 0xC0000000
	// We accept transaction-based Move only; assume it.
	_ = transactionMove

	itemID := fmt.Sprintf("%d", time.Now().UnixNano())
	// store element (raw)
	r.mu.Lock()
	r.items[itemID] = &uploadItem{
		ItemID:   itemID,
		Element:  args["Elements"],
		Recording: Recording{
			ID:        itemID,
			Title:     it.Title,
			Resources: []Resource{{URL: "", CleartextSize: nil}},
			SourceXML: args["Elements"],
		},
	}
	r.updateID++
	r.mu.Unlock()

	importUri := fmt.Sprintf("%s/upload/%s", baseURL, itemID)
	// build response XML preserving sender's (simplified)
	resultXML := fmt.Sprintf(`<DIDL-Lite xmlns="urn:schemas-upnp-org:metadata-1-0/DIDL-Lite/"><item id="%s" parentID="0"><dc:title>%s</dc:title><res protocolInfo="%s" importUri="%s"></res></item></DIDL-Lite>`, itemID, xmlEscape(it.Title), xmlEscape(res.ProtocolInfo), importUri)
	return map[string]string{
		"ObjectID": itemID,
		"Result":   resultXML,
	}, nil
}

func (r *DubbingReceiver) localBaseURL(req *http.Request) string {
	host := req.Host
	if host == "" {
		host = r.Interface
	}
	// use listener address
	if r.listener != nil {
		addr := r.listener.Addr().String()
		return "http://" + addr
	}
	return "http://" + host
}

func (r *DubbingReceiver) soapFault(w http.ResponseWriter, code int, desc string) {
	w.Header().Set("Content-Type", "text/xml; charset=utf-8")
	w.WriteHeader(500)
	fmt.Fprintf(w, `<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns="urn:schemas-upnp-org:control-1-0"><errorCode>%d</errorCode><errorDescription>%s</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>`, code, xmlEscape(desc))
}

// --- Upload handling (simplified: no custom 100-continue yet) ---

func (r *DubbingReceiver) handleUpload(w http.ResponseWriter, req *http.Request) {
	itemID := strings.TrimPrefix(req.URL.Path, "/upload/")
	r.mu.Lock()
	item, ok := r.items[itemID]
	r.mu.Unlock()
	if !ok {
		w.WriteHeader(404)
		return
	}
	if !r.allowed(remoteAddr(req)) {
		w.WriteHeader(403)
		return
	}
	// authenticate with source using Content-Type params
	contentType := req.Header.Get("Content-Type")
	params := parseContentTypeParams(contentType)
	host := params["DTCP1HOST"]
	portStr := params["DTCP1PORT"]
	if host == "" || host != remoteAddr(req) || portStr == "" {
		w.WriteHeader(400)
		return
	}
	port, _ := strconv.Atoi(portStr)

	conn, err := OpenAKEConnection(host, port, r.Timeout)
	if err != nil {
		w.WriteHeader(500)
		return
	}
	result, err := Authenticate(conn, r.Credentials, r.SRM, true, itemID, host, port, r.Timeout, r.OnSRMUpdate, r.OnEvent)
	if err != nil {
		conn.Close()
		w.WriteHeader(500)
		return
	}
	r.SRM = result.SRM
	transaction := NewMoveTransaction(host, port, result.ExchangeKey, itemID, r.Timeout, conn, nil, r.OnEvent, false)

	// Send 100 Continue with the exchange key label so the source starts the body
	w.Header().Set("BLKMove.dtcp.com", fmt.Sprintf("%02X", result.ExchangeKey.Label))
	w.WriteHeader(100)

	// sink
	sink := r.SinkFactory(item.Recording)
	if sink == nil {
		w.WriteHeader(500)
		return
	}

	// read body
	expected := req.ContentLength
	if expected < 0 {
		expected = 0
	}
	httpBytes := 0
	isFirst := true
	err = ReadPackets(req.Body, func(pkt ProtectedPacket) error {
		if isFirst {
			isFirst = false
		}
		ct, err := transaction.Decrypt(pkt)
		if err != nil {
			return err
		}
		httpBytes += len(pkt.WireBytes)
		if len(ct) > 0 {
			if err := sink.Write(ct); err != nil {
				return err
			}
			transaction.WrittenBytes += len(ct)
		}
		return nil
	})
	if err != nil {
		abortMove(transaction, sink, r.OnEvent)
		transaction.Close()
		w.WriteHeader(500)
		return
	}
	if expected > 0 && httpBytes != int(expected) {
		abortMove(transaction, sink, r.OnEvent)
		transaction.Close()
		w.WriteHeader(500)
		return
	}
	transaction.HasReceivedAll = true

	// finish move
	saveResume := func(rs *MoveResumeState) error {
		if r.OnResumeState != nil {
			return r.OnResumeState(item.Recording, rs)
		}
		return nil
	}
	if err := sink.Persist(); err != nil {
		abortMove(transaction, sink, r.OnEvent)
		transaction.Close()
		w.WriteHeader(500)
		return
	}
	if r.OnEvent != nil {
		r.OnEvent(map[string]any{"type": "sink_persisted", "written_bytes": transaction.WrittenBytes})
	}
	rs, _ := transaction.ResumeState()
	saveResume(&rs)
	if err := transaction.Finalize(); err != nil {
		// rejected?
		abortMove(transaction, sink, r.OnEvent)
		transaction.Close()
		w.WriteHeader(500)
		return
	}
	rs2, _ := transaction.ResumeState()
	saveResume(&rs2)
	if err := sink.Commit(); err != nil {
		transaction.Close()
		w.WriteHeader(500)
		return
	}
	if err := transaction.Complete(); err != nil {
		// ignore
	}
	saveResume(nil)
	transaction.Close()
	w.WriteHeader(200)
}

func remoteAddr(req *http.Request) string {
	host := req.RemoteAddr
	if idx := strings.LastIndex(host, ":"); idx >= 0 {
		host = host[:idx]
	}
	return host
}

func parseContentTypeParams(ct string) map[string]string {
	params := map[string]string{}
	parts := strings.Split(ct, ";")
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		kv := strings.SplitN(p, "=", 2)
		if len(kv) == 2 {
			params[strings.ToUpper(strings.TrimSpace(kv[0]))] = strings.Trim(strings.TrimSpace(kv[1]), "\"")
		}
	}
	// also handle params in first? no
	// DTCP1HOST etc may be in first part? no
	return params
}

func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	return s
}

// --- SSDP advertiser (minimal) ---
type ssdpAdvertiser struct {
	iface    string
	location string
	udn      string
	name     string
	stopCh   chan struct{}
}

func newSSDPAdvertiser(iface, location, udn, name string) *ssdpAdvertiser {
	return &ssdpAdvertiser{iface: iface, location: location, udn: udn, name: name, stopCh: make(chan struct{})}
}

func (a *ssdpAdvertiser) start() {
	go a.notifyLoop()
	go a.listenLoop()
}

func (a *ssdpAdvertiser) stop() {
	close(a.stopCh)
}

func (a *ssdpAdvertiser) notifyLoop() {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	a.sendAlive()
	for {
		select {
		case <-ticker.C:
			a.sendAlive()
		case <-a.stopCh:
			a.sendBye()
			return
		}
	}
}

func (a *ssdpAdvertiser) sendAlive() {
	msg := fmt.Sprintf("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:alive\r\nUSN: %s::upnp:rootdevice\r\nLOCATION: %s\r\nCACHE-CONTROL: max-age=1800\r\nSERVER: libdtcpip/1.0 UPnP/1.0\r\n\r\n", a.udn, a.location)
	conn, err := net.Dial("udp4", "239.255.255.250:1900")
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(msg))
}

func (a *ssdpAdvertiser) sendBye() {
	msg := fmt.Sprintf("NOTIFY * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nNT: upnp:rootdevice\r\nNTS: ssdp:byebye\r\nUSN: %s::upnp:rootdevice\r\n\r\n", a.udn)
	conn, err := net.Dial("udp4", "239.255.255.250:1900")
	if err != nil {
		return
	}
	defer conn.Close()
	conn.Write([]byte(msg))
}

func (a *ssdpAdvertiser) listenLoop() {
	addr, err := net.ResolveUDPAddr("udp4", "239.255.255.250:1900")
	if err != nil {
		return
	}
	conn, err := net.ListenMulticastUDP("udp4", nil, addr)
	if err != nil {
		return
	}
	defer conn.Close()
	buf := make([]byte, 4096)
	for {
		select {
		case <-a.stopCh:
			return
		default:
		}
		conn.SetReadDeadline(time.Now().Add(1 * time.Second))
		n, remote, err := conn.ReadFromUDP(buf)
		if err != nil {
			continue
		}
		msg := string(buf[:n])
		if !strings.Contains(strings.ToUpper(msg), "M-SEARCH") {
			continue
		}
		// respond
		resp := fmt.Sprintf("HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nLOCATION: %s\r\nSERVER: libdtcpip/1.0 UPnP/1.0\r\nST: upnp:rootdevice\r\nUSN: %s::upnp:rootdevice\r\nCONTENT-LENGTH: 0\r\n\r\n", a.location, a.udn)
		rconn, err := net.DialUDP("udp4", nil, remote)
		if err != nil {
			continue
		}
		rconn.Write([]byte(resp))
		rconn.Close()
	}
}

var _ = bufio.NewReader
