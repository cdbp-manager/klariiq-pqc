package ntruplus

type poly [maxN]int16

const (
	barrettV = int32(((1 << 26) + q/2) / q)
)

func barrettReduce32(a int32) int16 {
	t := (barrettV*a + (1 << 25)) >> 26
	return int16(a - t*q)
}

func barrettReduce(a int16) int16 {
	return barrettReduce32(int32(a))
}

func montgomeryReduce(a int32) int16 {
	t := int16(a) * qInv
	return int16((a - int32(t)*q) >> 16)
}

func fqmul(a, b int16) int16 {
	return montgomeryReduce(int32(a) * int32(b))
}

func polyToBytes(r []byte, a *poly, n int) {
	half := n / 2
	if half == 0 {
		return
	}
	_ = r[3*half-1]
	_ = a[n-1]
	for i := 0; i < half; i++ {
		t0 := a[2*i]
		t0 += (t0 >> 15) & q
		t1 := a[2*i+1]
		t1 += (t1 >> 15) & q

		r[3*i] = byte(t0)
		r[3*i+1] = byte((t0 >> 8) | (t1 << 4))
		r[3*i+2] = byte(t1 >> 4)
	}
}

func polyFromBytes(r *poly, a []byte, n int) bool {
	var fail uint32
	half := n / 2
	_ = a[3*half-1]
	_ = r[n-1]
	for i := 0; i < half; i++ {
		b0 := uint16(a[3*i])
		b1 := uint16(a[3*i+1])
		b2 := uint16(a[3*i+2])
		t0 := (b0 | (b1 << 8)) & 0xFFF
		t1 := ((b1 >> 4) | (b2 << 4)) & 0xFFF

		r[2*i] = int16(t0)
		r[2*i+1] = int16(t1)

		fail |= uint32(q-1) - uint32(t0)
		fail |= uint32(q-1) - uint32(t1)
	}
	if (fail >> 31) != 0 {
		clear(r[:n])
		return false
	}
	return true
}

func polyCBD1(r *poly, buf []byte, n int) {
	n8 := n / 8
	_ = buf[2*n8-1]
	_ = r[n-1]
	for i := 0; i < n8; i++ {
		t0 := buf[i]
		t1 := buf[i+n8]
		base := 8 * i
		r[base+0] = int16((t0>>0)&1) - int16((t1>>0)&1)
		r[base+1] = int16((t0>>1)&1) - int16((t1>>1)&1)
		r[base+2] = int16((t0>>2)&1) - int16((t1>>2)&1)
		r[base+3] = int16((t0>>3)&1) - int16((t1>>3)&1)
		r[base+4] = int16((t0>>4)&1) - int16((t1>>4)&1)
		r[base+5] = int16((t0>>5)&1) - int16((t1>>5)&1)
		r[base+6] = int16((t0>>6)&1) - int16((t1>>6)&1)
		r[base+7] = int16((t0>>7)&1) - int16((t1>>7)&1)
	}
}

func polySOTPEncode(r *poly, msg, buf []byte, n int) {
	var tmp [maxN / 4]byte
	n8 := n / 8
	n4 := n / 4
	_ = buf[n4-1]
	_ = msg[n8-1]
	for i := 0; i < n8; i++ {
		tmp[i] = buf[i] ^ msg[i]
	}
	copy(tmp[n8:n4], buf[n8:n4])
	polyCBD1(r, tmp[:n4], n)
	clear(tmp[:n4])
}

func polySOTPDecode(msg []byte, a *poly, buf []byte, n int) uint8 {
	var fail uint32
	n8 := n / 8
	_ = buf[2*n8-1]
	_ = msg[n8-1]
	_ = a[n-1]
	for i := 0; i < n8; i++ {
		t0 := buf[i+n8]
		var t1 byte
		base := 8 * i
		for j := 0; j < 8; j++ {
			t2 := uint16(t0&1) + uint16(a[base+j])
			fail |= uint32(t2)
			t1 ^= byte(t2 << j)
			t0 >>= 1
		}
		msg[i] = t1 ^ buf[i]
	}
	fail >>= 1
	fail = (-fail) >> 31
	mask := byte(fail - 1)
	for i := 0; i < n8; i++ {
		msg[i] &= mask
	}
	return uint8(fail)
}

func polyNTT(a *poly, p *Params) {
	n := p.N
	zetas := p.zetas
	k := 1

	// First radix-2 layer (X^n - X^(n/2) + 1)
	{
		zeta := int32(zetas[k])
		k++
		half := n / 2
		a0 := a[0:half]
		a1 := a[half:n]
		_ = a1[len(a0)-1]
		for i := range a0 {
			u := int32(a0[i])
			v := int32(a1[i])
			t := int32(montgomeryReduce(zeta * v))
			a1[i] = barrettReduce32(u + v - t)
			a0[i] = barrettReduce32(u + t)
		}
	}

	// Radix-3 layers
	for step := n / 6; step >= p.radix3End; step /= 3 {
		for start := 0; start < n; start += 3 * step {
			zeta0 := int32(zetas[k])
			zeta1 := int32(zetas[k+1])
			k += 2
			a0 := a[start : start+step]
			a1 := a[start+step : start+2*step]
			a2 := a[start+2*step : start+3*step]
			_ = a1[len(a0)-1]
			_ = a2[len(a0)-1]
			for i := range a0 {
				u := int32(a0[i])
				t0 := int32(montgomeryReduce(zeta0 * int32(a1[i])))
				t1 := int32(montgomeryReduce(zeta1 * int32(a2[i])))
				t2 := int32(montgomeryReduce(omega * (t0 - t1)))
				a2[i] = barrettReduce32(u - t0 - t2)
				a1[i] = barrettReduce32(u - t1 + t2)
				a0[i] = barrettReduce32(u + t0 + t1)
			}
		}
	}

	// Radix-2 layers
	for step := p.radix2Start; step >= p.D; step >>= 1 {
		for start := 0; start < n; start += step << 1 {
			zeta := int32(zetas[k])
			k++
			a0 := a[start : start+step]
			a1 := a[start+step : start+2*step]
			_ = a1[len(a0)-1]
			for i := range a0 {
				u := int32(a0[i])
				t := int32(montgomeryReduce(zeta * int32(a1[i])))
				a1[i] = barrettReduce32(u - t)
				a0[i] = barrettReduce32(u + t)
			}
		}
	}
}

func polyInvNTT(a *poly, p *Params) {
	n := p.N
	zetas := p.zetas
	k := n/p.D - 1

	for step := p.D; step <= p.radix2Start; step <<= 1 {
		for start := 0; start < n; start += step << 1 {
			zeta := int32(zetas[k])
			k--
			a0 := a[start : start+step]
			a1 := a[start+step : start+2*step]
			_ = a1[len(a0)-1]
			for i := range a0 {
				u := int32(a0[i])
				t := int32(a1[i])
				a1[i] = montgomeryReduce(zeta * (t - u))
				a0[i] = barrettReduce32(u + t)
			}
		}
	}

	for step := p.radix3End; step <= n/6; step *= 3 {
		for start := 0; start < n; start += 3 * step {
			zeta1 := int32(zetas[k])
			zeta0 := int32(zetas[k-1])
			k -= 2
			a0 := a[start : start+step]
			a1 := a[start+step : start+2*step]
			a2 := a[start+2*step : start+3*step]
			_ = a1[len(a0)-1]
			_ = a2[len(a0)-1]
			for i := range a0 {
				u0 := int32(a0[i])
				u1 := int32(a1[i])
				u2 := int32(a2[i])
				t0 := int32(montgomeryReduce(omega * (u1 - u0)))
				t1 := montgomeryReduce(zeta0 * (u2 - u0 + t0))
				t2 := montgomeryReduce(zeta1 * (u2 - u1 - t0))
				a0[i] = barrettReduce32(u0 + u1 + u2)
				a1[i] = t1
				a2[i] = t2
			}
		}
	}

	half := n / 2
	nInv := int32(p.nInv)
	twoNInv := int32(p.twoNInv)
	a0 := a[0:half]
	a1 := a[half:n]
	_ = a1[len(a0)-1]
	for i := range a0 {
		u := int32(a0[i])
		v := int32(a1[i])
		t0 := int32(barrettReduce32(u + v))
		t1 := int32(montgomeryReduce(zMinusZ5 * (u - v)))
		a0[i] = montgomeryReduce(nInv * (t0 - t1))
		a1[i] = montgomeryReduce(twoNInv * t1)
	}
}

func fqinv(a int16) int16 {
	t0 := fqmul(a, a)
	t0 = fqmul(t0, t0)
	t0 = fqmul(t0, t0)
	t0 = fqmul(t0, t0)
	t1 := fqmul(t0, a)

	t0 = fqmul(t0, t0)
	t0 = fqmul(t0, t0)
	t0 = fqmul(t0, t0)
	t1 = fqmul(t0, t1)

	t0 = fqmul(t1, t0)
	t1 = fqmul(t0, t1)
	t1 = fqmul(t1, t0)
	t0 = fqmul(t1, t1)
	t0 = fqmul(t0, t0)
	t0 = fqmul(t0, t1)

	return fqmul(rInv, t0)
}

func baseinv4(r, a *[4]int16, zeta int16) bool {
	a0, a1, a2, a3 := int32(a[0]), int32(a[1]), int32(a[2]), int32(a[3])
	z := int32(zeta)

	t0 := int32(montgomeryReduce(a2*a2 - 2*a1*a3))
	t1 := int32(montgomeryReduce(a3 * a3))
	t0 = int32(montgomeryReduce(a0*a0 + t0*z))
	t1 = int32(montgomeryReduce(a1*a1 + t1*z - 2*a0*a2))
	t2 := int32(montgomeryReduce(t1 * z))

	t3 := montgomeryReduce(t0*t0 - t1*t2)
	if t3 == 0 {
		return false
	}

	r0 := int32(montgomeryReduce(a0*t0 + a2*t2))
	r1 := int32(montgomeryReduce(a3*t2 + a1*t0))
	r2 := int32(montgomeryReduce(a2*t0 + a0*t1))
	r3 := int32(montgomeryReduce(a1*t1 + a3*t0))

	inv := int32(fqinv(t3))

	r[0] = montgomeryReduce(r0 * inv)
	r[1] = -montgomeryReduce(r1 * inv)
	r[2] = montgomeryReduce(r2 * inv)
	r[3] = -montgomeryReduce(r3 * inv)
	return true
}

func baseinv3(r, a *[3]int16, zeta int16) bool {
	a0, a1, a2 := int32(a[0]), int32(a[1]), int32(a[2])
	z := int32(zeta)

	r0 := int32(montgomeryReduce(a1 * a2))
	r1 := int32(montgomeryReduce(a2 * a2))
	r2 := int32(montgomeryReduce(a1*a1 - a0*a2))
	r0 = int32(montgomeryReduce(a0*a0 - r0*z))
	r1 = int32(montgomeryReduce(r1*z - a0*a1))

	t := int32(montgomeryReduce(r2*a1 + r1*a2))
	t3 := montgomeryReduce(t*z + r0*a0)
	if t3 == 0 {
		return false
	}

	inv := int32(fqinv(t3))
	r[0] = montgomeryReduce(r0 * inv)
	r[1] = montgomeryReduce(r1 * inv)
	r[2] = montgomeryReduce(r2 * inv)
	return true
}

func polyBaseInv(r, a *poly, p *Params) bool {
	d := p.D
	blocks := p.N / (2 * d)
	zetas := p.zetas[blocks : 2*blocks]
	if d == 4 {
		for i, zeta := range zetas {
			i0 := 8 * i
			i1 := i0 + 4
			if !baseinv4((*[4]int16)(r[i0:i0+4]), (*[4]int16)(a[i0:i0+4]), zeta) ||
				!baseinv4((*[4]int16)(r[i1:i1+4]), (*[4]int16)(a[i1:i1+4]), -zeta) {
				clear(r[:p.N])
				return false
			}
		}
	} else {
		for i, zeta := range zetas {
			i0 := 6 * i
			i1 := i0 + 3
			if !baseinv3((*[3]int16)(r[i0:i0+3]), (*[3]int16)(a[i0:i0+3]), zeta) ||
				!baseinv3((*[3]int16)(r[i1:i1+3]), (*[3]int16)(a[i1:i1+3]), -zeta) {
				clear(r[:p.N])
				return false
			}
		}
	}
	return true
}

func basemul4(r, a, b *[4]int16, zeta int16) {
	a0, a1, a2, a3 := int32(a[0]), int32(a[1]), int32(a[2]), int32(a[3])
	b0, b1, b2, b3 := int32(b[0]), int32(b[1]), int32(b[2]), int32(b[3])
	z := int32(zeta)

	t0 := int32(montgomeryReduce(a1*b3 + a2*b2 + a3*b1))
	t1 := int32(montgomeryReduce(a2*b3 + a3*b2))
	t2 := int32(montgomeryReduce(a3 * b3))

	c0 := int32(montgomeryReduce(t0*z + a0*b0))
	c1 := int32(montgomeryReduce(t1*z + a0*b1 + a1*b0))
	c2 := int32(montgomeryReduce(t2*z + a0*b2 + a1*b1 + a2*b0))
	c3 := int32(montgomeryReduce(a0*b3 + a1*b2 + a2*b1 + a3*b0))

	r[0] = montgomeryReduce(c0 * rSq)
	r[1] = montgomeryReduce(c1 * rSq)
	r[2] = montgomeryReduce(c2 * rSq)
	r[3] = montgomeryReduce(c3 * rSq)
}

func basemul3(r, a, b *[3]int16, zeta int16) {
	a0, a1, a2 := int32(a[0]), int32(a[1]), int32(a[2])
	b0, b1, b2 := int32(b[0]), int32(b[1]), int32(b[2])
	z := int32(zeta)

	r0 := int32(montgomeryReduce(a2*b1 + a1*b2))
	r1 := int32(montgomeryReduce(a2 * b2))

	r0 = int32(montgomeryReduce(r0*z + a0*b0))
	r1 = int32(montgomeryReduce(r1*z + a0*b1 + a1*b0))
	r2 := int32(montgomeryReduce(a2*b0 + a1*b1 + a0*b2))

	r[0] = montgomeryReduce(r0 * rSq)
	r[1] = montgomeryReduce(r1 * rSq)
	r[2] = montgomeryReduce(r2 * rSq)
}

func polyBaseMul(r, a, b *poly, p *Params) {
	d := p.D
	blocks := p.N / (2 * d)
	zetas := p.zetas[blocks : 2*blocks]
	if d == 4 {
		for i, zeta := range zetas {
			i0 := 8 * i
			i1 := i0 + 4
			basemul4((*[4]int16)(r[i0:i0+4]), (*[4]int16)(a[i0:i0+4]), (*[4]int16)(b[i0:i0+4]), zeta)
			basemul4((*[4]int16)(r[i1:i1+4]), (*[4]int16)(a[i1:i1+4]), (*[4]int16)(b[i1:i1+4]), -zeta)
		}
	} else {
		for i, zeta := range zetas {
			i0 := 6 * i
			i1 := i0 + 3
			basemul3((*[3]int16)(r[i0:i0+3]), (*[3]int16)(a[i0:i0+3]), (*[3]int16)(b[i0:i0+3]), zeta)
			basemul3((*[3]int16)(r[i1:i1+3]), (*[3]int16)(a[i1:i1+3]), (*[3]int16)(b[i1:i1+3]), -zeta)
		}
	}
}

func polyAdd(r, a, b *poly, n int) {
	_ = r[n-1]
	_ = a[n-1]
	_ = b[n-1]
	for i := 0; i < n; i++ {
		r[i] = barrettReduce32(int32(a[i]) + int32(b[i]))
	}
}

func polySub(r, a, b *poly, n int) {
	_ = r[n-1]
	_ = a[n-1]
	_ = b[n-1]
	for i := 0; i < n; i++ {
		r[i] = a[i] - b[i]
	}
}

func polyTriple(r *poly, n int) {
	_ = r[n-1]
	for i := 0; i < n; i++ {
		r[i] *= 3
	}
}

func polyCrepMod3(r *poly, n int) {
	const v = int32(((1 << 15) + 3/2) / 3)
	_ = r[n-1]
	for i := 0; i < n; i++ {
		t0 := r[i]
		t0 += (t0 >> 15) & q
		t0 -= (q + 1) / 2
		t0 += (t0 >> 15) & q
		t0 -= (q - 1) / 2

		t1 := int16((v*int32(t0) + (1 << 14)) >> 15)
		t1 *= 3
		r[i] = t0 - t1
	}
}
