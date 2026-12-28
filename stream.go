package pqc

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"io"
	"runtime"
	"sync"
	"sync/atomic"
)

const (
	// StreamChunkSize is the 64 KiB plaintext chunk size for streaming AEAD.
	// Keeps memory strictly O(1) even for 100+ GiB files while saturating AES-NI / ARMv8 Crypto.
	StreamChunkSize = 64 * 1024
	chunkFrameHdr   = 4 + 1 // uint32(plaintextLen) + uint8(finalFlag)
)

var (
	plainBufPool = sync.Pool{New: func() any { b := make([]byte, StreamChunkSize); return &b }}
	wireBufPool  = sync.Pool{New: func() any { b := make([]byte, chunkFrameHdr+StreamChunkSize+wireGCMTagLen); return &b }}
)

func deriveChunkNonce(dst *[wireNonceLen]byte, baseNonce []byte, chunkIdx uint64) {
	copy(dst[:], baseNonce)
	v := binary.BigEndian.Uint64(dst[4:12]) ^ chunkIdx
	binary.BigEndian.PutUint64(dst[4:12], v)
}

func buildChunkAAD(dst, header, userAAD []byte, chunkIdx uint64, isFinal byte) []byte {
	dst = append(dst[:0], header...)
	dst = append(dst, userAAD...)
	var tail [9]byte
	binary.BigEndian.PutUint64(tail[:8], chunkIdx)
	tail[8] = isFinal
	dst = append(dst, tail[:]...)
	return dst
}

// SealStream encrypts an arbitrary-size stream r into w using a single Hybrid PQC
// handshake (X25519 + ML-KEM-1024) followed by 64 KiB chunked AES-256-GCM frames.
func (s *Sealer) SealStream(w io.Writer, r io.Reader, aad []byte) (int64, error) {
	var key [32]byte
	defer clear(key[:])

	xEPK, mlCT, err := s.encapsulate(&key)
	if err != nil {
		return 0, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, err
	}

	var baseNonce [wireNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return 0, err
	}

	var header [BinaryHeaderSize]byte
	copy(header[0:4], wireMagic)
	header[4] = EnvelopeVersion
	header[5] = wireModeStream
	copy(header[6:12], s.keyIDRaw[:])
	copy(header[12:44], xEPK)
	copy(header[44:1612], mlCT)
	copy(header[1612:BinaryHeaderSize], baseNonce[:])

	if _, err := w.Write(header[:]); err != nil {
		return 0, err
	}

	pBufPtr := plainBufPool.Get().(*[]byte)
	defer plainBufPool.Put(pBufPtr)
	plainBuf := *pBufPtr

	wBufPtr := wireBufPool.Get().(*[]byte)
	defer wireBufPool.Put(wBufPtr)
	wireBuf := *wBufPtr

	var aadStack [BinaryHeaderSize + 256 + 9]byte
	var chunkAAD []byte
	if len(aad) <= 256 {
		chunkAAD = aadStack[:0]
	} else {
		chunkAAD = make([]byte, 0, BinaryHeaderSize+len(aad)+9)
	}
	var nonce [wireNonceLen]byte
	var chunkIdx uint64
	var totalPlain int64

	for {
		n, rerr := io.ReadFull(r, plainBuf)
		isEOF := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !isEOF {
			return totalPlain, rerr
		}

		var isFinal byte
		if isEOF {
			isFinal = 1
		}

		binary.BigEndian.PutUint32(wireBuf[0:4], uint32(n))
		wireBuf[4] = isFinal
		deriveChunkNonce(&nonce, baseNonce[:], chunkIdx)
		chunkAAD = buildChunkAAD(chunkAAD, header[:], aad, chunkIdx, isFinal)

		sealed := gcm.Seal(wireBuf[:chunkFrameHdr], nonce[:], plainBuf[:n], chunkAAD)
		if _, err := w.Write(sealed); err != nil {
			return totalPlain, err
		}

		totalPlain += int64(n)
		chunkIdx++
		if isFinal == 1 {
			break
		}
	}
	return totalPlain, nil
}

// OpenStream decrypts a Hybrid PQC stream produced by SealStream or SealStreamParallel in O(1) memory.
func (o *Opener) OpenStream(w io.Writer, r io.Reader, aad []byte) (int64, error) {
	var header [BinaryHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, ErrDecryptionFailed
	}
	if string(header[0:4]) != wireMagic || header[4] != EnvelopeVersion || header[5] != wireModeStream {
		return 0, ErrUnsupportedAlg
	}
	if string(header[6:12]) != string(o.keyIDRaw[:]) {
		return 0, ErrKeyIDMismatch
	}

	xEPK := header[12:44]
	mlCT := header[44:1612]
	baseNonce := header[1612:BinaryHeaderSize]

	var key [32]byte
	defer clear(key[:])
	if err := o.decapsulate(&key, xEPK, mlCT); err != nil {
		return 0, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, err
	}

	pBufPtr := plainBufPool.Get().(*[]byte)
	defer plainBufPool.Put(pBufPtr)
	plainBuf := *pBufPtr

	wBufPtr := wireBufPool.Get().(*[]byte)
	defer wireBufPool.Put(wBufPtr)
	wireBuf := *wBufPtr

	var aadStack [BinaryHeaderSize + 256 + 9]byte
	var chunkAAD []byte
	if len(aad) <= 256 {
		chunkAAD = aadStack[:0]
	} else {
		chunkAAD = make([]byte, 0, BinaryHeaderSize+len(aad)+9)
	}
	var nonce [wireNonceLen]byte
	var chunkIdx uint64
	var totalPlain int64

	for {
		if _, err := io.ReadFull(r, wireBuf[:chunkFrameHdr]); err != nil {
			if err == io.EOF {
				return totalPlain, ErrTruncatedStream
			}
			return totalPlain, ErrDecryptionFailed
		}
		ptLen := binary.BigEndian.Uint32(wireBuf[0:4])
		isFinal := wireBuf[4]
		if ptLen > StreamChunkSize || (isFinal != 0 && isFinal != 1) {
			return totalPlain, ErrDecryptionFailed
		}

		ctLen := int(ptLen) + wireGCMTagLen
		ctSlice := wireBuf[chunkFrameHdr : chunkFrameHdr+ctLen]
		if _, err := io.ReadFull(r, ctSlice); err != nil {
			return totalPlain, ErrDecryptionFailed
		}

		deriveChunkNonce(&nonce, baseNonce, chunkIdx)
		chunkAAD = buildChunkAAD(chunkAAD, header[:], aad, chunkIdx, isFinal)

		pt, err := gcm.Open(plainBuf[:0], nonce[:], ctSlice, chunkAAD)
		if err != nil {
			return totalPlain, ErrDecryptionFailed
		}
		if len(pt) > 0 {
			if _, err := w.Write(pt); err != nil {
				return totalPlain, err
			}
			totalPlain += int64(len(pt))
		}
		chunkIdx++
		if isFinal == 1 {
			var extra [1]byte
			if n, _ := r.Read(extra[:]); n > 0 {
				return totalPlain, ErrDecryptionFailed
			}
			return totalPlain, nil
		}
	}
}

func resolveWorkers(workers int) int {
	if workers <= 0 {
		workers = runtime.GOMAXPROCS(0)
	}
	if workers < 1 {
		workers = 1
	}
	if workers > 16 {
		workers = 16
	}
	return workers
}

type sealJob struct {
	chunkIdx uint64
	isFinal  byte
	plainLen int
	plainBP  *[]byte
	wireBP   *[]byte
	done     chan error
}

// SealStreamParallel encrypts r into w across multiple CPU cores while producing the
// exact same binary wire format as SealStream (100% interchangeable with OpenStream).
// Pass workers <= 0 to automatically use runtime.GOMAXPROCS(0) (capped at 16).
func (s *Sealer) SealStreamParallel(w io.Writer, r io.Reader, aad []byte, workers int) (int64, error) {
	workers = resolveWorkers(workers)
	if workers == 1 {
		return s.SealStream(w, r, aad)
	}

	var key [32]byte
	defer clear(key[:])
	xEPK, mlCT, err := s.encapsulate(&key)
	if err != nil {
		return 0, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, err
	}

	var baseNonce [wireNonceLen]byte
	if _, err := io.ReadFull(rand.Reader, baseNonce[:]); err != nil {
		return 0, err
	}

	var header [BinaryHeaderSize]byte
	copy(header[0:4], wireMagic)
	header[4] = EnvelopeVersion
	header[5] = wireModeStream
	copy(header[6:12], s.keyIDRaw[:])
	copy(header[12:44], xEPK)
	copy(header[44:1612], mlCT)
	copy(header[1612:BinaryHeaderSize], baseNonce[:])

	if _, err := w.Write(header[:]); err != nil {
		return 0, err
	}

	jobCh := make(chan *sealJob, workers*2)
	orderCh := make(chan *sealJob, workers*2)
	var aborted atomic.Bool

	// Worker pool: encrypts chunks concurrently with zero locks.
	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var aadStack [BinaryHeaderSize + 256 + 9]byte
			var chunkAAD []byte
			if len(aad) <= 256 {
				chunkAAD = aadStack[:0]
			} else {
				chunkAAD = make([]byte, 0, BinaryHeaderSize+len(aad)+9)
			}
			var nonce [wireNonceLen]byte
			for j := range jobCh {
				if aborted.Load() {
					j.done <- nil
					continue
				}
				wireBuf := *j.wireBP
				binary.BigEndian.PutUint32(wireBuf[0:4], uint32(j.plainLen))
				wireBuf[4] = j.isFinal
				deriveChunkNonce(&nonce, baseNonce[:], j.chunkIdx)
				chunkAAD = buildChunkAAD(chunkAAD, header[:], aad, j.chunkIdx, j.isFinal)
				gcm.Seal(wireBuf[:chunkFrameHdr], nonce[:], (*j.plainBP)[:j.plainLen], chunkAAD)
				j.done <- nil
			}
		}()
	}

	// Ordered writer goroutine: drains jobs strictly in sequence 0, 1, 2, ...
	var writeErr error
	var totalPlain int64
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for j := range orderCh {
			<-j.done
			if writeErr == nil && !aborted.Load() {
				outLen := chunkFrameHdr + j.plainLen + wireGCMTagLen
				if _, err := w.Write((*j.wireBP)[:outLen]); err != nil {
					writeErr = err
					aborted.Store(true)
				} else {
					totalPlain += int64(j.plainLen)
				}
			}
			plainBufPool.Put(j.plainBP)
			wireBufPool.Put(j.wireBP)
		}
	}()

	var readErr error
	var chunkIdx uint64
	for !aborted.Load() {
		pBP := plainBufPool.Get().(*[]byte)
		n, rerr := io.ReadFull(r, *pBP)
		isEOF := rerr == io.EOF || rerr == io.ErrUnexpectedEOF
		if rerr != nil && !isEOF {
			plainBufPool.Put(pBP)
			readErr = rerr
			aborted.Store(true)
			break
		}
		var isFinal byte
		if isEOF {
			isFinal = 1
		}
		j := &sealJob{
			chunkIdx: chunkIdx,
			isFinal:  isFinal,
			plainLen: n,
			plainBP:  pBP,
			wireBP:   wireBufPool.Get().(*[]byte),
			done:     make(chan error, 1),
		}
		orderCh <- j
		jobCh <- j
		chunkIdx++
		if isFinal == 1 {
			break
		}
	}

	close(jobCh)
	close(orderCh)
	wg.Wait()
	<-writerDone

	if readErr != nil {
		return totalPlain, readErr
	}
	return totalPlain, writeErr
}

type openJob struct {
	chunkIdx uint64
	isFinal  byte
	plainLen int
	wireBP   *[]byte
	plainBP  *[]byte
	done     chan error
}

// OpenStreamParallel decrypts and authenticates a stream across multiple CPU cores.
// 100% wire-compatible with SealStream and SealStreamParallel.
func (o *Opener) OpenStreamParallel(w io.Writer, r io.Reader, aad []byte, workers int) (int64, error) {
	workers = resolveWorkers(workers)
	if workers == 1 {
		return o.OpenStream(w, r, aad)
	}

	var header [BinaryHeaderSize]byte
	if _, err := io.ReadFull(r, header[:]); err != nil {
		return 0, ErrDecryptionFailed
	}
	if string(header[0:4]) != wireMagic || header[4] != EnvelopeVersion || header[5] != wireModeStream {
		return 0, ErrUnsupportedAlg
	}
	if string(header[6:12]) != string(o.keyIDRaw[:]) {
		return 0, ErrKeyIDMismatch
	}

	xEPK := header[12:44]
	mlCT := header[44:1612]
	baseNonce := header[1612:BinaryHeaderSize]

	var key [32]byte
	defer clear(key[:])
	if err := o.decapsulate(&key, xEPK, mlCT); err != nil {
		return 0, err
	}
	blk, err := aes.NewCipher(key[:])
	if err != nil {
		return 0, err
	}
	gcm, err := cipher.NewGCM(blk)
	if err != nil {
		return 0, err
	}

	jobCh := make(chan *openJob, workers*2)
	orderCh := make(chan *openJob, workers*2)
	var aborted atomic.Bool

	var wg sync.WaitGroup
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			var aadStack [BinaryHeaderSize + 256 + 9]byte
			var chunkAAD []byte
			if len(aad) <= 256 {
				chunkAAD = aadStack[:0]
			} else {
				chunkAAD = make([]byte, 0, BinaryHeaderSize+len(aad)+9)
			}
			var nonce [wireNonceLen]byte
			for j := range jobCh {
				if aborted.Load() {
					j.done <- nil
					continue
				}
				ctLen := j.plainLen + wireGCMTagLen
				ctSlice := (*j.wireBP)[chunkFrameHdr : chunkFrameHdr+ctLen]
				deriveChunkNonce(&nonce, baseNonce, j.chunkIdx)
				chunkAAD = buildChunkAAD(chunkAAD, header[:], aad, j.chunkIdx, j.isFinal)
				if _, err := gcm.Open((*j.plainBP)[:0], nonce[:], ctSlice, chunkAAD); err != nil {
					aborted.Store(true)
					j.done <- ErrDecryptionFailed
					continue
				}
				j.done <- nil
			}
		}()
	}

	var writeErr error
	var totalPlain int64
	writerDone := make(chan struct{})
	go func() {
		defer close(writerDone)
		for j := range orderCh {
			derr := <-j.done
			if writeErr == nil {
				if derr != nil {
					writeErr = derr
					aborted.Store(true)
				} else if j.plainLen > 0 {
					if _, err := w.Write((*j.plainBP)[:j.plainLen]); err != nil {
						writeErr = err
						aborted.Store(true)
					} else {
						totalPlain += int64(j.plainLen)
					}
				}
			}
			wireBufPool.Put(j.wireBP)
			plainBufPool.Put(j.plainBP)
		}
	}()

	var readErr error
	var chunkIdx uint64
	for !aborted.Load() {
		wBP := wireBufPool.Get().(*[]byte)
		wireBuf := *wBP
		if _, err := io.ReadFull(r, wireBuf[:chunkFrameHdr]); err != nil {
			wireBufPool.Put(wBP)
			if err == io.EOF {
				readErr = ErrTruncatedStream
			} else {
				readErr = ErrDecryptionFailed
			}
			aborted.Store(true)
			break
		}
		ptLen := binary.BigEndian.Uint32(wireBuf[0:4])
		isFinal := wireBuf[4]
		if ptLen > StreamChunkSize || (isFinal != 0 && isFinal != 1) {
			wireBufPool.Put(wBP)
			readErr = ErrDecryptionFailed
			aborted.Store(true)
			break
		}
		ctLen := int(ptLen) + wireGCMTagLen
		if _, err := io.ReadFull(r, wireBuf[chunkFrameHdr:chunkFrameHdr+ctLen]); err != nil {
			wireBufPool.Put(wBP)
			readErr = ErrDecryptionFailed
			aborted.Store(true)
			break
		}
		j := &openJob{
			chunkIdx: chunkIdx,
			isFinal:  isFinal,
			plainLen: int(ptLen),
			wireBP:   wBP,
			plainBP:  plainBufPool.Get().(*[]byte),
			done:     make(chan error, 1),
		}
		orderCh <- j
		jobCh <- j
		chunkIdx++
		if isFinal == 1 {
			var extra [1]byte
			if n, _ := r.Read(extra[:]); n > 0 {
				readErr = ErrDecryptionFailed
				aborted.Store(true)
			}
			break
		}
	}

	close(jobCh)
	close(orderCh)
	wg.Wait()
	<-writerDone

	if writeErr != nil {
		return totalPlain, writeErr
	}
	return totalPlain, readErr
}
