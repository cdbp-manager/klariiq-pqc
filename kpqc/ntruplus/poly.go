package ntruplus

type poly [maxN]int16

func barrettReduce(a int16) int16 {
	const v = ((1 << 26) + q/2) / q
	t := int16((int32(v)*int32(a) + (1 << 25)) >> 26)
	return a - t*q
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
	for i := 0; i < half; i++ {
		t0 := (uint16(a[3*i]) | (uint16(a[3*i+1]) << 8)) & 0xFFF
		t1 := ((uint16(a[3*i+1]) >> 4) | (uint16(a[3*i+2]) << 4)) & 0xFFF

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
	for i := 0; i < n8; i++ {
		t0 := buf[i]
		t1 := buf[i+n8]
		for j := 0; j < 8; j++ {
			r[8*i+j] = int16(t0&1) - int16(t1&1)
			t0 >>= 1
			t1 >>= 1
		}
	}
}

func polySOTPEncode(r *poly, msg, buf []byte, n int) {
	var tmp [maxN / 4]byte
	n8 := n / 8
	n4 := n / 4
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
	for i := 0; i < n8; i++ {
		t0 := buf[i+n8]
		var t1 byte
		for j := 0; j < 8; j++ {
			t2 := uint16(t0&1) + uint16(a[8*i+j])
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

	{
		zeta := zetas[k]
		k++
		half := n / 2
		for i := 0; i < half; i++ {
			t := fqmul(zeta, a[i+half])
			a[i+half] = barrettReduce(a[i] + a[i+half] - t)
			a[i] = barrettReduce(a[i] + t)
		}
	}

	for step := n / 6; step >= p.radix3End; step /= 3 {
		for start := 0; start < n; start += 3 * step {
			zeta0 := zetas[k]
			zeta1 := zetas[k+1]
			k += 2
			for i := start; i < start+step; i++ {
				t0 := fqmul(zeta0, a[i+step])
				t1 := fqmul(zeta1, a[i+2*step])
				t2 := fqmul(omega, t0-t1)
				a[i+2*step] = barrettReduce(a[i] - t0 - t2)
				a[i+step] = barrettReduce(a[i] - t1 + t2)
				a[i] = barrettReduce(a[i] + t0 + t1)
			}
		}
	}

	for step := p.radix2Start; step >= p.D; step >>= 1 {
		for start := 0; start < n; start += step << 1 {
			zeta := zetas[k]
			k++
			for i := start; i < start+step; i++ {
				t := fqmul(zeta, a[i+step])
				a[i+step] = barrettReduce(a[i] - t)
				a[i] = barrettReduce(a[i] + t)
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
			zeta := zetas[k]
			k--
			for i := start; i < start+step; i++ {
				t := a[i+step]
				a[i+step] = fqmul(zeta, t-a[i])
				a[i] = barrettReduce(a[i] + t)
			}
		}
	}

	for step := p.radix3End; step <= n/6; step *= 3 {
		for start := 0; start < n; start += 3 * step {
			zeta1 := zetas[k]
			zeta0 := zetas[k-1]
			k -= 2
			for i := start; i < start+step; i++ {
				t0 := fqmul(omega, a[i+step]-a[i])
				t1 := fqmul(zeta0, a[i+2*step]-a[i]+t0)
				t2 := fqmul(zeta1, a[i+2*step]-a[i+step]-t0)
				a[i] = barrettReduce(a[i] + a[i+step] + a[i+2*step])
				a[i+step] = t1
				a[i+2*step] = t2
			}
		}
	}

	half := n / 2
	for i := 0; i < half; i++ {
		t0 := barrettReduce(a[i] + a[i+half])
		t1 := fqmul(zMinusZ5, a[i]-a[i+half])
		a[i] = fqmul(p.nInv, t0-t1)
		a[i+half] = fqmul(p.twoNInv, t1)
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

func baseinv4(r, a []int16, zeta int16) bool {
	a0, a1, a2, a3 := int32(a[0]), int32(a[1]), int32(a[2]), int32(a[3])
	z := int32(zeta)

	t0 := montgomeryReduce(a2*a2 - 2*a1*a3)
	t1 := montgomeryReduce(a3 * a3)
	t0 = montgomeryReduce(a0*a0 + int32(t0)*z)
	t1 = montgomeryReduce(a1*a1 + int32(t1)*z - 2*a0*a2)
	t2 := montgomeryReduce(int32(t1) * z)

	t3 := montgomeryReduce(int32(t0)*int32(t0) - int32(t1)*int32(t2))
	if t3 == 0 {
		return false
	}

	r0 := montgomeryReduce(a0*int32(t0) + a2*int32(t2))
	r1 := montgomeryReduce(a3*int32(t2) + a1*int32(t0))
	r2 := montgomeryReduce(a2*int32(t0) + a0*int32(t1))
	r3 := montgomeryReduce(a1*int32(t1) + a3*int32(t0))

	t3 = fqinv(t3)

	r[0] = montgomeryReduce(int32(r0) * int32(t3))
	r[1] = -montgomeryReduce(int32(r1) * int32(t3))
	r[2] = montgomeryReduce(int32(r2) * int32(t3))
	r[3] = -montgomeryReduce(int32(r3) * int32(t3))
	return true
}

func baseinv3(r, a []int16, zeta int16) bool {
	a0, a1, a2 := int32(a[0]), int32(a[1]), int32(a[2])
	z := int32(zeta)

	r0 := montgomeryReduce(a1 * a2)
	r1 := montgomeryReduce(a2 * a2)
	r2 := montgomeryReduce(a1*a1 - a0*a2)
	r0 = montgomeryReduce(a0*a0 - int32(r0)*z)
	r1 = montgomeryReduce(int32(r1)*z - a0*a1)

	t := montgomeryReduce(int32(r2)*a1 + int32(r1)*a2)
	t = montgomeryReduce(int32(t)*z + int32(r0)*a0)
	if t == 0 {
		return false
	}

	t = fqinv(t)
	r[0] = montgomeryReduce(int32(r0) * int32(t))
	r[1] = montgomeryReduce(int32(r1) * int32(t))
	r[2] = montgomeryReduce(int32(r2) * int32(t))
	return true
}

func polyBaseInv(r, a *poly, p *Params) bool {
	d := p.D
	blocks := p.N / (2 * d)
	zetaBase := blocks
	if d == 4 {
		for i := 0; i < blocks; i++ {
			i0 := 2 * 4 * i
			i1 := i0 + 4
			zeta := p.zetas[zetaBase+i]
			if !baseinv4(r[i0:i0+4], a[i0:i0+4], zeta) || !baseinv4(r[i1:i1+4], a[i1:i1+4], -zeta) {
				clear(r[:p.N])
				return false
			}
		}
	} else {
		for i := 0; i < blocks; i++ {
			i0 := 2 * 3 * i
			i1 := i0 + 3
			zeta := p.zetas[zetaBase+i]
			if !baseinv3(r[i0:i0+3], a[i0:i0+3], zeta) || !baseinv3(r[i1:i1+3], a[i1:i1+3], -zeta) {
				clear(r[:p.N])
				return false
			}
		}
	}
	return true
}

func basemul4(r, a, b []int16, zeta int16) {
	a0, a1, a2, a3 := int32(a[0]), int32(a[1]), int32(a[2]), int32(a[3])
	b0, b1, b2, b3 := int32(b[0]), int32(b[1]), int32(b[2]), int32(b[3])
	z := int32(zeta)

	t0 := montgomeryReduce(a1*b3 + a2*b2 + a3*b1)
	t1 := montgomeryReduce(a2*b3 + a3*b2)
	t2 := montgomeryReduce(a3 * b3)

	c0 := montgomeryReduce(int32(t0)*z + a0*b0)
	c1 := montgomeryReduce(int32(t1)*z + a0*b1 + a1*b0)
	c2 := montgomeryReduce(int32(t2)*z + a0*b2 + a1*b1 + a2*b0)
	c3 := montgomeryReduce(a0*b3 + a1*b2 + a2*b1 + a3*b0)

	r[0] = montgomeryReduce(int32(c0) * rSq)
	r[1] = montgomeryReduce(int32(c1) * rSq)
	r[2] = montgomeryReduce(int32(c2) * rSq)
	r[3] = montgomeryReduce(int32(c3) * rSq)
}

func basemul3(r, a, b []int16, zeta int16) {
	a0, a1, a2 := int32(a[0]), int32(a[1]), int32(a[2])
	b0, b1, b2 := int32(b[0]), int32(b[1]), int32(b[2])
	z := int32(zeta)

	r0 := montgomeryReduce(a2*b1 + a1*b2)
	r1 := montgomeryReduce(a2 * b2)

	r0 = montgomeryReduce(int32(r0)*z + a0*b0)
	r1 = montgomeryReduce(int32(r1)*z + a0*b1 + a1*b0)
	r2 := montgomeryReduce(a2*b0 + a1*b1 + a0*b2)

	r[0] = montgomeryReduce(int32(r0) * rSq)
	r[1] = montgomeryReduce(int32(r1) * rSq)
	r[2] = montgomeryReduce(int32(r2) * rSq)
}

func polyBaseMul(r, a, b *poly, p *Params) {
	d := p.D
	blocks := p.N / (2 * d)
	zetaBase := blocks
	if d == 4 {
		for i := 0; i < blocks; i++ {
			i0 := 2 * 4 * i
			i1 := i0 + 4
			zeta := p.zetas[zetaBase+i]
			basemul4(r[i0:i0+4], a[i0:i0+4], b[i0:i0+4], zeta)
			basemul4(r[i1:i1+4], a[i1:i1+4], b[i1:i1+4], -zeta)
		}
	} else {
		for i := 0; i < blocks; i++ {
			i0 := 2 * 3 * i
			i1 := i0 + 3
			zeta := p.zetas[zetaBase+i]
			basemul3(r[i0:i0+3], a[i0:i0+3], b[i0:i0+3], zeta)
			basemul3(r[i1:i1+3], a[i1:i1+3], b[i1:i1+3], -zeta)
		}
	}
}

func polyAdd(r, a, b *poly, n int) {
	for i := 0; i < n; i++ {
		r[i] = barrettReduce(a[i] + b[i])
	}
}

func polySub(r, a, b *poly, n int) {
	for i := 0; i < n; i++ {
		r[i] = a[i] - b[i]
	}
}

func polyTriple(r *poly, n int) {
	for i := 0; i < n; i++ {
		r[i] *= 3
	}
}

func polyCrepMod3(r *poly, n int) {
	const v = ((1 << 15) + 3/2) / 3
	for i := 0; i < n; i++ {
		t0 := r[i]
		t0 += (t0 >> 15) & q
		t0 -= (q + 1) / 2
		t0 += (t0 >> 15) & q
		t0 -= (q - 1) / 2

		t1 := int16((int32(v)*int32(t0) + (1 << 14)) >> 15)
		t1 *= 3
		r[i] = t0 - t1
	}
}
