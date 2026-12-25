package main

import (
	"bytes"
	"encoding/binary"
	"image"
	"image/color"
	"image/png"
	"math"
	"os"
	"path/filepath"
)

// generateTrafficIconPNG renders a crisp rounded shield/traffic-light badge icon
// using pure Go stdlib graphics (zero external assets).
func generateTrafficIconPNG(size int, status string) []byte {
	img := image.NewNRGBA(image.Rect(0, 0, size, size))

	bg := color.NRGBA{15, 23, 42, 255}     // deep slate
	border := color.NRGBA{51, 65, 85, 255} // crisp slate border
	accent := color.NRGBA{16, 185, 129, 255}
	dimRed := color.NRGBA{69, 26, 30, 255}
	dimAmb := color.NRGBA{72, 54, 18, 255}
	dimGrn := color.NRGBA{16, 56, 44, 255}

	redCol := dimRed
	ambCol := dimAmb
	grnCol := dimGrn

	switch status {
	case "red":
		accent = color.NRGBA{239, 68, 68, 255}
		redCol = accent
	case "amber":
		accent = color.NRGBA{245, 158, 11, 255}
		ambCol = accent
	case "paused":
		accent = color.NRGBA{100, 116, 139, 255}
		ambCol = color.NRGBA{148, 163, 184, 255}
	default: // green / app
		accent = color.NRGBA{16, 185, 129, 255}
		grnCol = accent
	}

	s := float64(size)
	pad := s * 0.08
	rad := s * 0.22
	stroke := math.Max(1.0, s*0.05)

	// Draw rounded rectangle housing with subtle crisp border
	for y := 0; y < size; y++ {
		for x := 0; x < size; x++ {
			fx := float64(x) + 0.5
			fy := float64(y) + 0.5
			d := roundedRectSDF(fx-s/2, fy-s/2, s/2-pad, s/2-pad, rad)
			if d <= 0.5 {
				alpha := clamp01(0.5 - d)
				c := bg
				if d > -stroke {
					c = border
				}
				// Highlight top edge ring subtly in status color
				if status == "app" || status == "green" || status == "amber" || status == "red" {
					if d > -stroke*1.05 && d <= 0.5 {
						c = mixColor(border, accent, 0.55)
					}
				}
				c.A = uint8(float64(c.A) * alpha)
				img.SetNRGBA(x, y, c)
			}
		}
	}

	// Draw three crisp traffic light discs vertically
	cx := s * 0.5
	dotR := s * 0.11
	if status == "red" || status == "amber" || status == "green" {
		// Make active dot crisp and bright, inactive dots subtle
		dots := []struct {
			cy float64
			c  color.NRGBA
		}{
			{s * 0.27, redCol},
			{s * 0.50, ambCol},
			{s * 0.73, grnCol},
		}
		if size <= 20 {
			// At tiny 16px tray size, render a bold solid status ring + core for instant glanceability
			drawCircle(img, cx, s*0.5, s*0.30, accent)
			drawCircle(img, cx, s*0.5, s*0.14, color.NRGBA{255, 255, 255, 210})
		} else {
			for _, dt := range dots {
				drawCircle(img, cx, dt.cy, dotR, dt.c)
			}
		}
	} else {
		dots := []struct {
			cy float64
			c  color.NRGBA
		}{
			{s * 0.27, redCol},
			{s * 0.50, ambCol},
			{s * 0.73, grnCol},
		}
		if size <= 20 {
			drawCircle(img, cx, s*0.5, s*0.30, accent)
		} else {
			for _, dt := range dots {
				drawCircle(img, cx, dt.cy, dotR, dt.c)
			}
		}
	}

	var buf bytes.Buffer
	_ = png.Encode(&buf, img)
	return buf.Bytes()
}

// generateICO builds a valid multi-resolution PNG-in-ICO binary (16, 32, 48, 256).
func generateICO(status string) []byte {
	sizes := []int{16, 32, 48, 256}
	pngs := make([][]byte, len(sizes))
	for i, sz := range sizes {
		pngs[i] = generateTrafficIconPNG(sz, status)
	}

	var out bytes.Buffer
	// ICONDIR header (6 bytes)
	_ = binary.Write(&out, binary.LittleEndian, uint16(0))          // reserved
	_ = binary.Write(&out, binary.LittleEndian, uint16(1))          // type = icon
	_ = binary.Write(&out, binary.LittleEndian, uint16(len(sizes))) // image count

	offset := uint32(6 + 16*len(sizes))
	for i, sz := range sizes {
		w := uint8(sz)
		if sz >= 256 {
			w = 0 // 0 means 256 in ICO spec
		}
		out.WriteByte(w)
		out.WriteByte(w)
		out.WriteByte(0) // color palette
		out.WriteByte(0) // reserved
		_ = binary.Write(&out, binary.LittleEndian, uint16(1)) // color planes
		_ = binary.Write(&out, binary.LittleEndian, uint16(32)) // bits per pixel
		_ = binary.Write(&out, binary.LittleEndian, uint32(len(pngs[i])))
		_ = binary.Write(&out, binary.LittleEndian, offset)
		offset += uint32(len(pngs[i]))
	}
	for _, p := range pngs {
		out.Write(p)
	}
	return out.Bytes()
}

func writeIconFiles(iconDir string) error {
	for _, st := range []string{"app", "green", "amber", "red", "paused"} {
		data := generateICO(st)
		if err := os.WriteFile(filepath.Join(iconDir, st+".ico"), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

func roundedRectSDF(px, py, hw, hh, r float64) float64 {
	qx := math.Abs(px) - hw + r
	qy := math.Abs(py) - hh + r
	outside := math.Hypot(math.Max(qx, 0), math.Max(qy, 0))
	inside := math.Min(math.Max(qx, qy), 0)
	return outside + inside - r
}

func drawCircle(img *image.NRGBA, cx, cy, r float64, c color.NRGBA) {
	b := img.Bounds()
	minX := int(math.Max(float64(b.Min.X), math.Floor(cx-r-1)))
	maxX := int(math.Min(float64(b.Max.X-1), math.Ceil(cx+r+1)))
	minY := int(math.Max(float64(b.Min.Y), math.Floor(cy-r-1)))
	maxY := int(math.Min(float64(b.Max.Y-1), math.Ceil(cy+r+1)))
	for y := minY; y <= maxY; y++ {
		for x := minX; x <= maxX; x++ {
			d := math.Hypot(float64(x)+0.5-cx, float64(y)+0.5-cy) - r
			if d <= 0.5 {
				cov := clamp01(0.5 - d)
				dst := img.NRGBAAt(x, y)
				img.SetNRGBA(x, y, blendNRGBA(dst, c, cov))
			}
		}
	}
}

func clamp01(v float64) float64 {
	if v < 0 {
		return 0
	}
	if v > 1 {
		return 1
	}
	return v
}

func mixColor(a, b color.NRGBA, t float64) color.NRGBA {
	return color.NRGBA{
		R: uint8(float64(a.R)*(1-t) + float64(b.R)*t),
		G: uint8(float64(a.G)*(1-t) + float64(b.G)*t),
		B: uint8(float64(a.B)*(1-t) + float64(b.B)*t),
		A: uint8(float64(a.A)*(1-t) + float64(b.A)*t),
	}
}

func blendNRGBA(dst, src color.NRGBA, cov float64) color.NRGBA {
	sa := (float64(src.A) / 255.0) * cov
	da := float64(dst.A) / 255.0
	oa := sa + da*(1-sa)
	if oa == 0 {
		return color.NRGBA{}
	}
	return color.NRGBA{
		R: uint8((float64(src.R)*sa + float64(dst.R)*da*(1-sa)) / oa),
		G: uint8((float64(src.G)*sa + float64(dst.G)*da*(1-sa)) / oa),
		B: uint8((float64(src.B)*sa + float64(dst.B)*da*(1-sa)) / oa),
		A: uint8(oa * 255),
	}
}
