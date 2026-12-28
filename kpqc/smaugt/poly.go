package smaugt

type poly [polyN]int16
type polyvec [maxK]poly

const (
	karatsubaN = 64
	nSB        = polyN >> 2     // 64
	nSBRes     = 2*nSB - 1      // 127
)

func karatsubaSimple(a, b []uint16, resultFinal []uint16) {
	var d01 [karatsubaN/2 - 1]uint16
	var d0123 [karatsubaN/2 - 1]uint16
	var d23 [karatsubaN/2 - 1]uint16
	var resultD01 [karatsubaN - 1]uint16

	clear(resultFinal[:2*karatsubaN-1])

	const q4 = karatsubaN / 4 // 16
	for i := 0; i < q4; i++ {
		acc1 := a[i]
		acc2 := a[i+q4]
		acc3 := a[i+2*q4]
		acc4 := a[i+3*q4]
		for j := 0; j < q4; j++ {
			acc5 := b[j]
			acc6 := b[j+q4]

			resultFinal[i+j] += acc1 * acc5
			resultFinal[i+j+2*q4] += acc2 * acc6

			acc7 := acc5 + acc6
			acc8 := acc1 + acc2
			d01[i+j] += acc7 * acc8

			acc7 = b[j+2*q4]
			acc8 = b[j+3*q4]
			resultFinal[i+j+4*q4] += acc7 * acc3
			resultFinal[i+j+6*q4] += acc8 * acc4

			acc9 := acc3 + acc4
			acc10 := acc7 + acc8
			d23[i+j] += acc9 * acc10

			acc5 = acc5 + acc7
			acc7 = acc1 + acc3
			resultD01[i+j] += acc5 * acc7

			acc6 = acc6 + acc8
			acc8 = acc2 + acc4
			resultD01[i+j+2*q4] += acc6 * acc8

			acc5 = acc5 + acc6
			acc7 = acc7 + acc8
			d0123[i+j] += acc5 * acc7
		}
	}

	for i := 0; i < karatsubaN/2-1; i++ {
		d0123[i] = d0123[i] - resultD01[i] - resultD01[i+2*q4]
		d01[i] = d01[i] - resultFinal[i] - resultFinal[i+2*q4]
		d23[i] = d23[i] - resultFinal[i+4*q4] - resultFinal[i+6*q4]
	}

	for i := 0; i < karatsubaN/2-1; i++ {
		resultD01[i+q4] += d0123[i]
		resultFinal[i+q4] += d01[i]
		resultFinal[i+5*q4] += d23[i]
	}

	for i := 0; i < karatsubaN-1; i++ {
		resultD01[i] = resultD01[i] - resultFinal[i] - resultFinal[i+karatsubaN]
	}

	for i := 0; i < karatsubaN-1; i++ {
		resultFinal[i+karatsubaN/2] += resultD01[i]
	}
}

func toomCook4Way(a1, b1 *poly, result *[2 * polyN]uint16) {
	const (
		inv3  uint32 = 43691
		inv9  uint32 = 36409
		inv15 uint32 = 61167
	)

	var aw1, aw2, aw3, aw4, aw5, aw6, aw7 [nSB]uint16
	var bw1, bw2, bw3, bw4, bw5, bw6, bw7 [nSB]uint16
	var w1, w2, w3, w4, w5, w6, w7 [nSBRes]uint16

	for j := 0; j < nSB; j++ {
		r0 := uint16(a1[j])
		r1 := uint16(a1[j+nSB])
		r2 := uint16(a1[j+2*nSB])
		r3 := uint16(a1[j+3*nSB])
		r4 := r0 + r2
		r5 := r1 + r3
		aw3[j] = r4 + r5
		aw4[j] = r4 - r5
		r4 = ((r0 << 2) + r2) << 1
		r5 = (r1 << 2) + r3
		aw5[j] = r4 + r5
		aw6[j] = r4 - r5
		aw2[j] = (r3 << 3) + (r2 << 2) + (r1 << 1) + r0
		aw7[j] = r0
		aw1[j] = r3
	}

	for j := 0; j < nSB; j++ {
		r0 := uint16(b1[j])
		r1 := uint16(b1[j+nSB])
		r2 := uint16(b1[j+2*nSB])
		r3 := uint16(b1[j+3*nSB])
		r4 := r0 + r2
		r5 := r1 + r3
		bw3[j] = r4 + r5
		bw4[j] = r4 - r5
		r4 = ((r0 << 2) + r2) << 1
		r5 = (r1 << 2) + r3
		bw5[j] = r4 + r5
		bw6[j] = r4 - r5
		bw2[j] = (r3 << 3) + (r2 << 2) + (r1 << 1) + r0
		bw7[j] = r0
		bw1[j] = r3
	}

	karatsubaSimple(aw1[:], bw1[:], w1[:])
	karatsubaSimple(aw2[:], bw2[:], w2[:])
	karatsubaSimple(aw3[:], bw3[:], w3[:])
	karatsubaSimple(aw4[:], bw4[:], w4[:])
	karatsubaSimple(aw5[:], bw5[:], w5[:])
	karatsubaSimple(aw6[:], bw6[:], w6[:])
	karatsubaSimple(aw7[:], bw7[:], w7[:])

	for i := 0; i < nSBRes; i++ {
		r0 := w1[i]
		r1 := w2[i]
		r2 := w3[i]
		r3 := w4[i]
		r4 := w5[i]
		r5 := w6[i]
		r6 := w7[i]

		r1 = r1 + r4
		r5 = r5 - r4
		r3 = (r3 - r2) >> 1
		r4 = r4 - r0
		r4 = r4 - (r6 << 6)
		r4 = (r4 << 1) + r5
		r2 = r2 + r3
		r1 = r1 - (r2 << 6) - r2
		r2 = r2 - r6
		r2 = r2 - r0
		r1 = r1 + 45*r2
		r4 = uint16((uint32(uint16(r4-(r2<<3))) * inv3) >> 3)
		r5 = r5 + r1
		r1 = uint16((uint32(uint16(r1+(r3<<4))) * inv9) >> 1)
		r3 = -(r3 + r1)
		r5 = uint16((uint32(uint16(30*r1-r5)) * inv15) >> 2)
		r2 = r2 - r4
		r1 = r1 - r5

		result[i] += r6
		result[i+64] += r5
		result[i+128] += r4
		result[i+192] += r3
		result[i+256] += r2
		result[i+320] += r1
		result[i+384] += r0
	}
}

func polyMulAcc(a, b, res *poly) {
	var c [2 * polyN]uint16
	toomCook4Way(a, b, &c)
	for i := polyN; i < 2*polyN; i++ {
		res[i-polyN] += int16(c[i-polyN] - c[i])
	}
}

func vecVecMult(r *poly, a, b *polyvec, k int) {
	for i := 0; i < k; i++ {
		polyMulAcc(&a[i], &b[i], r)
	}
}

func vecVecMultAdd(r *poly, a, b *polyvec, k int, mod uint) {
	var al polyvec
	var res poly
	for i := 0; i < k; i++ {
		for j := 0; j < polyN; j++ {
			al[i][j] = a[i][j] >> mod
		}
	}
	vecVecMult(&res, &al, b, k)
	for j := 0; j < polyN; j++ {
		r[j] += res[j] << mod
	}
}

func matrixVecMultAdd(r *polyvec, a *[maxK]polyvec, b *polyvec, p *Params) {
	var at polyvec
	k := p.K
	mod := p.Mod16LogQ
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			for idx := 0; idx < polyN; idx++ {
				at[j][idx] = a[j][i][idx] >> mod
			}
		}
		vecVecMult(&r[i], &at, b, k)
		for idx := 0; idx < polyN; idx++ {
			r[i][idx] <<= mod
		}
	}
}

func matrixVecMultSub(r *polyvec, a *[maxK]polyvec, b *polyvec, p *Params) {
	var al polyvec
	var res poly
	k := p.K
	mod := p.Mod16LogQ
	for i := 0; i < k; i++ {
		for j := 0; j < k; j++ {
			for idx := 0; idx < polyN; idx++ {
				al[j][idx] = a[i][j][idx] >> mod
			}
		}
		clear(res[:])
		vecVecMult(&res, &al, b, k)
		for idx := 0; idx < polyN; idx++ {
			r[i][idx] -= res[idx] << mod
		}
	}
}
