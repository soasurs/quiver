package transport

// TxItem describes one pre-framed Quiver plaintext ready for in-place encryption and batched send.
// The plaintext frame must reside at Buf[aeadHeaderSize : aeadHeaderSize+PlainLen], with
// cap(Buf) >= aeadHeaderSize + PlainLen + AEADTagSize.
type TxItem struct {
	PeerID   uint8
	Buf      []byte
	PlainLen int
}
