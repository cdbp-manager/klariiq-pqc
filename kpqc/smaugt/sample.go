package smaugt

import "crypto/sha3"

func load24LE(x []byte) uint32 {
	return uint32(x[0]) | (uint32(x[1]) << 8) | (uint32(x[2]) << 16)
}

func load32LE(x []byte) uint32 {
	return uint32(x[0]) | (uint32(x[1]) << 8) | (uint32(x[2]) << 16) | (uint32(x[3]) << 24)
}

func spCBD(r *poly, buf []byte, v Variant) {
	switch v {
	case SMAUGT1:
		for i := 0; i < polyN/8; i++ {
			t := load24LE(buf[3*i:])
			d := t & 0x00249249
			d &= (t >> 1) & 0x00249249
			s := (t >> 2) & 0x00249249
			for j := 0; j < 8; j++ {
				a := int16((d >> (3 * j)) & 1)
				sb := int32((s >> (3 * j)) & 1)
				r[8*i+j] = a * int16(((sb-1)^-2)|1)
			}
		}
	case SMAUGT3:
		for i := 0; i < polyN/16; i++ {
			t := load32LE(buf[4*i:])
			for j := 0; j < 16; j++ {
				a := int16((t >> (2*j + 0)) & 1)
				b := int16((t >> (2*j + 1)) & 1)
				r[16*i+j] = a - b
			}
		}
	case SMAUGT5:
		for i := 0; i < polyN/8; i++ {
			t := load32LE(buf[4*i:])
			d := t & 0x11111111
			d |= (t >> 1) & 0x11111111
			d &= (t >> 2) & 0x11111111
			s := (t >> 3) & 0x11111111
			for j := 0; j < 8; j++ {
				a := int16((d >> (4 * j)) & 1)
				sb := int32((s >> (4 * j)) & 1)
				r[8*i+j] = a * int16(((sb-1)^-2)|1)
			}
		}
	}
}

// loadDG64LE matches SMAUG-T v1.1.1 reference src/dg.c load64_littleendian exactly.
func loadDG64LE(out *[dgSeedLen]uint64, in []byte) {
	pos := 0
	for i := 0; i < dgSeedLen/10; i++ {
		for j := 0; j < 10; j++ {
			out[j] = uint64(in[pos+j]) |
				(uint64(in[pos+10+j]) << 8) |
				(uint64(in[pos+20+j]) << 16) |
				(uint64(in[pos+30+j]) << 24) |
				(uint64(in[pos+40+j]) << 32) |
				(uint64(in[pos+50+j]) << 40) |
				(uint64(in[pos+60+j]) << 48) |
				(uint64(in[pos+70+j]) << 56)
		}
		pos += 80
	}
}

func dGaussianPoly(op *poly, seed []byte, p *Params) {
	var seedTemp [dgSeedLen]uint64
	var buf [dgSeedLen * 8]byte

	h := sha3.NewSHAKE256()
	_, _ = h.Write(seed[:cryptoBytes+1])
	_, _ = h.Read(buf[:])

	loadDG64LE(&seedTemp, buf[:])

	j := 0
	for i := 0; i < polyN; i += 64 {
		x := seedTemp[j : j+10]
		s0 := (x[0] & x[1] & x[2] & x[3] & x[4] & x[5] & x[7] & ^x[8]) |
			(x[0] & x[3] & x[4] & x[5] & x[6] & x[8]) |
			(x[1] & x[3] & x[4] & x[5] & x[6] & x[8]) |
			(x[2] & x[3] & x[4] & x[5] & x[6] & x[8]) |
			(^x[2] & ^x[3] & ^x[6] & x[8]) | (^x[1] & ^x[3] & ^x[6] & x[8]) |
			(x[6] & x[7] & ^x[8]) | (^x[5] & ^x[6] & x[8]) |
			(^x[4] & ^x[6] & x[8]) | (^x[7] & x[8])
		s1 := (x[1] & x[2] & x[4] & x[5] & x[7] & x[8]) |
			(x[3] & x[4] & x[5] & x[7] & x[8]) | (x[6] & x[7] & x[8])

		for k := 0; k < 64; k++ {
			val := uint16(((s0 >> k) & 1) | (((s1 >> k) & 1) << 1))
			sign := uint16((x[9] >> k) & 1)
			op[i+k] = int16((((-sign) ^ val) + sign) << p.Mod16LogQ)
		}
		j += dgRandBits
	}
}

func dGaussian(op *polyvec, seed []byte, p *Params) {
	var extSeed [cryptoBytes + 1]byte
	copy(extSeed[:cryptoBytes], seed[:cryptoBytes])
	for i := 0; i < p.K; i++ {
		extSeed[cryptoBytes] = byte(p.K * i)
		dGaussianPoly(&op[i], extSeed[:], p)
	}
}

func rejSampleMod(si *[polyN]int16, rnd *[hwtSeedBytes / 2]uint16) bool {
	j := polyN
	for i := 0; i < polyN; i++ {
		s := uint16(polyN - i)
		t := uint16(65536 % uint32(s))

		m := uint32(rnd[i]) * uint32(s)
		l := uint16(m)
		for l < t {
			if j >= hwtSeedBytes/2 {
				return false
			}
			m = uint32(rnd[j]) * uint32(s)
			j++
			l = uint16(m)
		}
		si[i] = int16(m >> 16)
	}
	return true
}

func hwtSample(res *poly, seed []byte, hs int) bool {
	var si [polyN]int16
	var rnd [hwtSeedBytes / 2]uint16
	var sign [polyN / 4]byte
	var buf [hwtSeedBytes]byte

	st := sha3.NewSHAKE256()
	_, _ = st.Write(seed[:cryptoBytes+2])
	_, _ = st.Read(buf[:])

	for i := 0; i < hwtSeedBytes/2; i++ {
		rnd[i] = uint16(buf[2*i]) | (uint16(buf[2*i+1]) << 8)
	}
	if !rejSampleMod(&si, &rnd) {
		return false
	}

	_, _ = st.Read(sign[:])

	c0 := int16(polyN - hs)
	for i := 0; i < polyN; i++ {
		t0 := (si[i] - c0) >> 15
		c0 += t0
		r := 1 + t0
		sIdx := (((i >> 4) >> 3) << 4) + (i & 0x0f)
		sShift := uint((i >> 4) & 0x07)
		sBit := int16(((int(sign[sIdx]>>sShift) << 1) & 0x02) - 1)
		res[i] = (-r) & sBit
	}
	return true
}
