//go:build ignore

// Render each Windows icon size at its own stroke weight.
package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
)

func pixel(x, y, weight float64) color.RGBA {
	dx, dy := math.Max(0, math.Abs(x-.5)-.225), math.Max(0, math.Abs(y-.5)-.225)
	if math.Hypot(dx, dy) > .26 {
		return color.RGBA{}
	}
	if math.Hypot(x-.72, y-.25) < weight*1.61 {
		return color.RGBA{96, 255, 209, 255}
	}
	edge := math.Hypot(math.Abs(x-.5)-.22, math.Max(0, math.Abs(y-.5)-.25))
	if edge < weight || (x >= .28 && x <= .72 && math.Abs(.5*(x-.5)-.44*(y-.5)) < .666*weight) {
		return color.RGBA{255, 255, 255, 255}
	}
	t := .32*x + .68*y
	return color.RGBA{uint8(20 + 17*t), uint8(143 - 83*t), uint8(255 - 48*t), 255}
}

func render(size int) []byte {
	im := image.NewRGBA(image.Rect(0, 0, size, size))
	weight := .067
	if size <= 24 {
		weight = .076
	}
	const samples = 8
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			var r, g, b, a int
			for i := 0; i < samples*samples; i++ {
				c := pixel((float64(x*samples+i%samples)+.5)/float64(size*samples), (float64(y*samples+i/samples)+.5)/float64(size*samples), weight)
				r += int(c.R)
				g += int(c.G)
				b += int(c.B)
				a += int(c.A)
			}
			avg := func(v int) uint8 { return uint8((v + samples*samples/2) / (samples * samples)) }
			im.SetRGBA(x, y, color.RGBA{avg(r), avg(g), avg(b), avg(a)})
		}
	}
	var out bytes.Buffer
	if err := png.Encode(&out, im); err != nil {
		panic(err)
	}
	return out.Bytes()
}

func main() {
	sizes := []int{16, 20, 24, 32, 40, 48, 64, 80, 96, 128, 256}
	ico := make([]byte, 6+16*len(sizes))
	le := binary.LittleEndian
	le.PutUint16(ico[2:], 1)
	le.PutUint16(ico[4:], uint16(len(sizes)))
	for i, size := range sizes {
		p := render(size)
		e := ico[6+16*i:]
		e[0], e[1] = byte(size), byte(size)
		le.PutUint16(e[4:], 1)
		le.PutUint16(e[6:], 32)
		le.PutUint32(e[8:], uint32(len(p)))
		le.PutUint32(e[12:], uint32(len(ico)))
		ico = append(ico, p...)
	}
	if err := os.WriteFile("norain.ico", ico, 0644); err != nil {
		panic(err)
	}
}
