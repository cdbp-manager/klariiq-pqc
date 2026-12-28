package smaugt

func packSPoly(out []byte, s *poly) {
	for i := 0; i < polyN/4; i++ {
		d := i * 4
		out[i] = byte((1-s[d])&0x03) |
			byte(((1-s[d+1])&0x03)<<2) |
			byte(((1-s[d+2])&0x03)<<4) |
			byte(((1-s[d+3])&0x03)<<6)
	}
}

func unpackSPoly(s *poly, in []byte) {
	for i := 0; i < polyN/4; i++ {
		d := i * 4
		b := in[i]
		s[d] = 1 - int16(b&0x03)
		s[d+1] = 1 - int16((b>>2)&0x03)
		s[d+2] = 1 - int16((b>>4)&0x03)
		s[d+3] = 1 - int16((b>>6)&0x03)
	}
}

func packR2_4(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 2 {
		out[idx] = byte(data[i]&0x0f) | byte((data[i+1]&0x0f)<<4)
		idx++
	}
}

func unpackR2_4(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 2 {
		b := in[idx]
		idx++
		data[i] = int16(b & 0x0f)
		data[i+1] = int16((b >> 4) & 0x0f)
	}
}

func packR2_5(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		var packed uint64
		for j := 0; j < 8; j++ {
			packed |= uint64(data[i+j]&0x1f) << (5 * j)
		}
		out[idx] = byte(packed)
		out[idx+1] = byte(packed >> 8)
		out[idx+2] = byte(packed >> 16)
		out[idx+3] = byte(packed >> 24)
		out[idx+4] = byte(packed >> 32)
		idx += 5
	}
}

func unpackR2_5(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		packed := uint64(in[idx]) |
			(uint64(in[idx+1]) << 8) |
			(uint64(in[idx+2]) << 16) |
			(uint64(in[idx+3]) << 24) |
			(uint64(in[idx+4]) << 32)
		idx += 5
		for j := 0; j < 8; j++ {
			data[i+j] = int16((packed >> (5 * j)) & 0x1f)
		}
	}
}

func packR2_7(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		var packed uint64
		for j := 0; j < 8; j++ {
			packed |= uint64(data[i+j]&0x7f) << (7 * j)
		}
		out[idx] = byte(packed)
		out[idx+1] = byte(packed >> 8)
		out[idx+2] = byte(packed >> 16)
		out[idx+3] = byte(packed >> 24)
		out[idx+4] = byte(packed >> 32)
		out[idx+5] = byte(packed >> 40)
		out[idx+6] = byte(packed >> 48)
		idx += 7
	}
}

func unpackR2_7(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		packed := uint64(in[idx]) |
			(uint64(in[idx+1]) << 8) |
			(uint64(in[idx+2]) << 16) |
			(uint64(in[idx+3]) << 24) |
			(uint64(in[idx+4]) << 32) |
			(uint64(in[idx+5]) << 40) |
			(uint64(in[idx+6]) << 48)
		idx += 7
		for j := 0; j < 8; j++ {
			data[i+j] = int16((packed >> (7 * j)) & 0x7f)
		}
	}
}

func packR2_8(out []byte, data *poly) {
	for i := 0; i < polyN; i++ {
		out[i] = byte(data[i])
	}
}

func unpackR2_8(data *poly, in []byte) {
	for i := 0; i < polyN; i++ {
		data[i] = int16(in[i])
	}
}

func packR2_9(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		var packed uint64
		for j := 0; j < 7; j++ {
			packed |= uint64(data[i+j]&0x01ff) << (9 * j)
		}
		packed |= uint64(data[i+7]&0x0001) << 63
		packed2 := byte(data[i+7] >> 1)

		out[idx] = byte(packed)
		out[idx+1] = byte(packed >> 8)
		out[idx+2] = byte(packed >> 16)
		out[idx+3] = byte(packed >> 24)
		out[idx+4] = byte(packed >> 32)
		out[idx+5] = byte(packed >> 40)
		out[idx+6] = byte(packed >> 48)
		out[idx+7] = byte(packed >> 56)
		out[idx+8] = packed2
		idx += 9
	}
}

func unpackR2_9(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		packed := uint64(in[idx]) |
			(uint64(in[idx+1]) << 8) |
			(uint64(in[idx+2]) << 16) |
			(uint64(in[idx+3]) << 24) |
			(uint64(in[idx+4]) << 32) |
			(uint64(in[idx+5]) << 40) |
			(uint64(in[idx+6]) << 48) |
			(uint64(in[idx+7]) << 56)
		packed2 := in[idx+8]
		idx += 9
		for j := 0; j < 7; j++ {
			data[i+j] = int16((packed >> (9 * j)) & 0x01ff)
		}
		data[i+7] = int16((packed >> 63) & 0x0001)
		data[i+7] |= (int16(packed2) << 1) & 0x01fe
	}
}

func packR2_10(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 4 {
		var packed uint64
		for j := 0; j < 4; j++ {
			packed |= uint64((data[i+j]>>6)&0x03ff) << (10 * j)
		}
		out[idx] = byte(packed)
		out[idx+1] = byte(packed >> 8)
		out[idx+2] = byte(packed >> 16)
		out[idx+3] = byte(packed >> 24)
		out[idx+4] = byte(packed >> 32)
		idx += 5
	}
}

func unpackR2_10(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 4 {
		packed := uint64(in[idx]) |
			(uint64(in[idx+1]) << 8) |
			(uint64(in[idx+2]) << 16) |
			(uint64(in[idx+3]) << 24) |
			(uint64(in[idx+4]) << 32)
		idx += 5
		for j := 0; j < 4; j++ {
			data[i+j] = int16(((packed >> (10 * j)) & 0x03ff) << 6)
		}
	}
}

func packR2_11(out []byte, data *poly) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		var packed uint64
		for j := 0; j < 5; j++ {
			packed |= uint64((data[i+j]>>5)&0x07ff) << (11 * j)
		}
		packed |= uint64((data[i+5]>>5)&0x0001) << 55

		packed2 := uint32((data[i+5] >> 6) & 0x03ff)
		for j := 0; j < 2; j++ {
			packed2 |= uint32((data[i+6+j]>>5)&0x07ff) << (10 + 11*j)
		}

		out[idx] = byte(packed)
		out[idx+1] = byte(packed >> 8)
		out[idx+2] = byte(packed >> 16)
		out[idx+3] = byte(packed >> 24)
		out[idx+4] = byte(packed >> 32)
		out[idx+5] = byte(packed >> 40)
		out[idx+6] = byte(packed >> 48)

		out[idx+7] = byte(packed2)
		out[idx+8] = byte(packed2 >> 8)
		out[idx+9] = byte(packed2 >> 16)
		out[idx+10] = byte(packed2 >> 24)
		idx += 11
	}
}

func unpackR2_11(data *poly, in []byte) {
	idx := 0
	for i := 0; i < polyN; i += 8 {
		packed := uint64(in[idx]) |
			(uint64(in[idx+1]) << 8) |
			(uint64(in[idx+2]) << 16) |
			(uint64(in[idx+3]) << 24) |
			(uint64(in[idx+4]) << 32) |
			(uint64(in[idx+5]) << 40) |
			(uint64(in[idx+6]) << 48)
		packed2 := uint32(in[idx+7]) |
			(uint32(in[idx+8]) << 8) |
			(uint32(in[idx+9]) << 16) |
			(uint32(in[idx+10]) << 24)
		idx += 11

		for j := 0; j < 5; j++ {
			data[i+j] = int16(((packed >> (11 * j)) & 0x07ff) << 5)
		}
		data[i+5] = int16(((packed >> 55) & 0x0001) << 5)
		data[i+5] |= int16((packed2 & 0x03ff) << 6)
		for j := 0; j < 2; j++ {
			data[i+6+j] = int16(((packed2 >> (10 + 11*j)) & 0x07ff) << 5)
		}
	}
}

func packRingQ(out []byte, data *poly, p *Params) {
	if p.LogQ == 10 {
		packR2_10(out, data)
	} else {
		packR2_11(out, data)
	}
}

func unpackRingQ(data *poly, in []byte, p *Params) {
	if p.LogQ == 10 {
		unpackR2_10(data, in)
	} else {
		unpackR2_11(data, in)
	}
}

func packRingP(out []byte, data *poly, p *Params) {
	if p.LogP == 8 {
		packR2_8(out, data)
	} else {
		packR2_9(out, data)
	}
}

func unpackRingP(data *poly, in []byte, p *Params) {
	if p.LogP == 8 {
		unpackR2_8(data, in)
	} else {
		unpackR2_9(data, in)
	}
}

func packRingPPrime(out []byte, data *poly, p *Params) {
	switch p.LogPPrime {
	case 4:
		packR2_4(out, data)
	case 5:
		packR2_5(out, data)
	case 7:
		packR2_7(out, data)
	}
}

func unpackRingPPrime(data *poly, in []byte, p *Params) {
	switch p.LogPPrime {
	case 4:
		unpackR2_4(data, in)
	case 5:
		unpackR2_5(data, in)
	case 7:
		unpackR2_7(data, in)
	}
}
