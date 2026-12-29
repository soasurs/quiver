// Package control defines Quiver's length-prefixed JSON v2 control-plane protocol.
package control

import (
	"encoding/binary"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
)

const MaxMessageSize = 4 * 1024 * 1024

// Role describes a node's topological role used by the PCE for transit constraints.
type Role string

const (
	RoleDomestic Role = "domestic"
	RoleRelay    Role = "relay"
	RoleOversea  Role = "oversea"
)

const (
	LinkFamilyV4 = "v4"
	LinkFamilyV6 = "v6"
)

const (
	MsgRegister        = "register"
	MsgRegisterResp    = "register_resp"
	MsgPeerSync        = "peer_sync"
	MsgLinkReport      = "link_report"
	MsgFibPush         = "fib_push"
	MsgFibAck          = "fib_ack"
	MsgNodeDrain       = "node_drain"
	MsgHAVoteReq       = "ha_vote_req"
	MsgHAVoteResp      = "ha_vote_resp"
	MsgHAHeartbeat     = "ha_heartbeat"
	MsgHAHeartbeatResp = "ha_heartbeat_resp"
	MsgHAStepDown      = "ha_step_down"
)

var (
	ErrMessageTooLarge = errors.New("control: message exceeds max size")
	ErrEmptyType       = errors.New("control: empty message type")
)

// Envelope wraps every control-plane message sent over the persistent QUIC stream.
type Envelope struct {
	Type    string         `json:"type"`
	Payload jsontext.Value `json:"payload,omitempty"`
}

// RegisterReq is sent by an agent when establishing its control stream.
type RegisterReq struct {
	NodeID   uint8    `json:"node_id"`
	Name     string   `json:"name"`
	Role     Role     `json:"role"`
	Endpoint string   `json:"endpoint,omitempty"`
	Prefixes []string `json:"prefixes,omitempty"`
	Version  string   `json:"version,omitempty"`
}

// PeerInfo instructs an agent about an allowed direct neighbor (and optional IPv6 underlay).
type PeerInfo struct {
	NodeID       uint8  `json:"node_id"`
	Name         string `json:"name,omitempty"`
	Role         Role   `json:"role"`
	Endpoint     string `json:"endpoint,omitempty"`
	EndpointV6   string `json:"endpoint_v6,omitempty"`
	ActiveFamily string `json:"active_family,omitempty"`
	Dial         bool   `json:"dial"`
}

// RegisterResp acknowledges agent registration.
type RegisterResp struct {
	Accepted       bool       `json:"accepted"`
	Reason         string     `json:"reason,omitempty"`
	Peers          []PeerInfo `json:"peers,omitempty"`
	Epoch          uint64     `json:"epoch,omitzero"`
	RevokedSerials []string   `json:"revoked_serials,omitempty"`
	HARole         string     `json:"ha_role,omitempty"`
	IsLeader       bool       `json:"is_leader,omitzero"`
	LeaderID       string     `json:"leader_id,omitempty"`
	Term           uint64     `json:"term,omitzero"`
}

// PeerSync replaces an agent's allowed direct neighbor set.
type PeerSync struct {
	Peers          []PeerInfo `json:"peers"`
	RevokedSerials []string   `json:"revoked_serials,omitempty"`
}

// LinkMetrics summarizes one directed neighbor edge measured over a sliding window.
type LinkMetrics struct {
	PeerID   uint8   `json:"peer_id"`
	Family   string  `json:"family,omitempty"`
	Up       bool    `json:"up"`
	RTTP50Ms float64 `json:"rtt_p50_ms"`
	RTTP95Ms float64 `json:"rtt_p95_ms"`
	JitterMs float64 `json:"jitter_ms"`
	LossPct  float64 `json:"loss_pct"`
	TxBps    uint64  `json:"tx_bps,omitzero"`
	RxBps    uint64  `json:"rx_bps,omitzero"`
}

// LinkReport reports all direct peer metrics from one node to the controller.
type LinkReport struct {
	NodeID    uint8         `json:"node_id"`
	Timestamp int64         `json:"timestamp"`
	Links     []LinkMetrics `json:"links"`
}

// FibEntry maps a remote destination prefix to source-routed primary and backup paths.
type FibEntry struct {
	Prefix      string  `json:"prefix"`
	DstNodeID   uint8   `json:"dst_node_id"`
	PrimaryPath []uint8 `json:"primary_path,omitempty"`
	BackupPath  []uint8 `json:"backup_path,omitempty"`
}

// FibPush delivers a versioned full FIB snapshot to an edge node.
type FibPush struct {
	Epoch   uint64     `json:"epoch"`
	Entries []FibEntry `json:"entries"`
}

// FibAck confirms an agent applied a FibPush epoch.
type FibAck struct {
	NodeID uint8  `json:"node_id"`
	Epoch  uint64 `json:"epoch"`
}

// NodeDrain marks a node drained or active for graceful maintenance.
type NodeDrain struct {
	NodeID uint8  `json:"node_id"`
	Drain  bool   `json:"drain"`
	Reason string `json:"reason,omitempty"`
}

// HAVoteReq is sent by a controller candidate requesting quorum votes.
type HAVoteReq struct {
	Term        uint64 `json:"term"`
	CandidateID string `json:"candidate_id"`
	Priority    int    `json:"priority"`
}

// HAVoteResp replies to an HAVoteReq.
type HAVoteResp struct {
	Term    uint64 `json:"term"`
	VoterID string `json:"voter_id"`
	Granted bool   `json:"granted"`
	Reason  string `json:"reason,omitempty"`
}

// HAHeartbeat is sent periodically by the active leader to maintain its quorum lease
// and replicate manual operator drain state to standby controllers.
type HAHeartbeat struct {
	Term             uint64            `json:"term"`
	LeaderID         string            `json:"leader_id"`
	Priority         int               `json:"priority"`
	Epoch            uint64            `json:"epoch,omitzero"`
	ManualDrains     map[uint8]string  `json:"manual_drains,omitempty"`
	ConfigHash       string            `json:"config_hash,omitempty"`
	PeerConfigHashes map[string]string `json:"peer_config_hashes,omitempty"`
}

// HAHeartbeatResp acknowledges an HAHeartbeat.
type HAHeartbeatResp struct {
	Term       uint64 `json:"term"`
	FromID     string `json:"from_id"`
	OK         bool   `json:"ok"`
	ConfigHash string `json:"config_hash,omitempty"`
}

// HAStepDown notifies peer controllers that the leader is relinquishing leadership.
type HAStepDown struct {
	Term   uint64 `json:"term"`
	FromID string `json:"from_id"`
	Reason string `json:"reason,omitempty"`
}

// WriteMessage encodes msgType and payload as a length-prefixed JSON v2 envelope.
func WriteMessage(w io.Writer, msgType string, payload any) error {
	if msgType == "" {
		return ErrEmptyType
	}
	var raw jsontext.Value
	if payload != nil {
		b, err := json.Marshal(payload)
		if err != nil {
			return fmt.Errorf("control: marshal %s payload: %w", msgType, err)
		}
		raw = jsontext.Value(b)
	}
	envBytes, err := json.Marshal(Envelope{Type: msgType, Payload: raw})
	if err != nil {
		return fmt.Errorf("control: marshal envelope: %w", err)
	}
	if len(envBytes) > MaxMessageSize {
		return fmt.Errorf("%w: %d", ErrMessageTooLarge, len(envBytes))
	}
	var hdr [4]byte
	binary.BigEndian.PutUint32(hdr[:], uint32(len(envBytes)))
	if _, err := w.Write(hdr[:]); err != nil {
		return err
	}
	_, err = w.Write(envBytes)
	return err
}

// ReadEnvelope reads one length-prefixed JSON v2 envelope from r.
func ReadEnvelope(r io.Reader) (Envelope, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return Envelope{}, err
	}
	size := binary.BigEndian.Uint32(hdr[:])
	if size == 0 || size > MaxMessageSize {
		return Envelope{}, fmt.Errorf("%w: %d", ErrMessageTooLarge, size)
	}
	buf := make([]byte, size)
	if _, err := io.ReadFull(r, buf); err != nil {
		return Envelope{}, err
	}
	var env Envelope
	if err := json.Unmarshal(buf, &env); err != nil {
		return Envelope{}, fmt.Errorf("control: unmarshal envelope: %w", err)
	}
	if env.Type == "" {
		return Envelope{}, ErrEmptyType
	}
	return env, nil
}

// DecodePayload unmarshals an envelope's raw payload into T.
func DecodePayload[T any](env Envelope) (T, error) {
	var v T
	if len(env.Payload) == 0 {
		return v, nil
	}
	if err := json.Unmarshal(env.Payload, &v); err != nil {
		return v, fmt.Errorf("control: decode %s payload: %w", env.Type, err)
	}
	return v, nil
}
