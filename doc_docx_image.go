//go:build !cli

package main

// What decoding an embedded image of a Word document takes, computed from its
// header before anything is decoded (`run: convert_to_pdf`, doc_docx_html.go).

import (
	"encoding/binary"
	"image"
	"image/color"
)

// docxImageDecodeBytes is the memory image.Decode takes for a PNG or JPEG with
// this header: the pixel buffer of the colour model it declares, plus what the
// decoder keeps beside it. Pixel count alone says little: a 16-bit RGBA PNG is
// 8 bytes a pixel, an interlaced PNG also holds its largest pass (half the
// image), and a progressive JPEG keeps every coefficient as an int32 (4 bytes
// a sample) until its last scan.
func docxImageDecodeBytes(raw []byte, cfg image.Config, format string) int64 {
	pixels := int64(cfg.Width) * int64(cfg.Height)
	if format == "jpeg" {
		if n, ok := docxJPEGDecodeBytes(raw, pixels); ok {
			return n
		}
		// A frame header this code does not read the way the decoder does: the
		// largest layout the decoder supports (four components, progressive,
		// converted to CMYK).
		return pixels * 24
	}
	perPixel := int64(8)
	if _, paletted := cfg.ColorModel.(color.Palette); paletted {
		perPixel = 1
	} else {
		switch cfg.ColorModel {
		case color.GrayModel:
			perPixel = 1
		case color.Gray16Model:
			perPixel = 2
		case color.RGBAModel, color.NRGBAModel:
			perPixel = 4
		}
	}
	total := pixels * perPixel
	// IHDR's last byte: 1 is Adam7 interlacing.
	if len(raw) > 28 && raw[28] != 0 {
		total += total / 2
	}
	return total
}

// docxJPEGDecodeBytes reads a JPEG's markers up to its frame header (SOF0-2,
// the frames image/jpeg decodes) and returns what the decoder allocates for
// it: every component's samples in whole MCUs, four more bytes a sample when
// the frame is progressive, and a second image of 4 bytes a pixel when the
// result is converted (CMYK, or RGB stored without a YCbCr transform).
func docxJPEGDecodeBytes(raw []byte, pixels int64) (int64, bool) {
	if len(raw) < 4 || raw[0] != 0xFF || raw[1] != 0xD8 {
		return 0, false
	}
	jfif, adobe, adobeTransform := false, false, byte(0)
	for i := 2; i+4 <= len(raw); {
		if raw[i] != 0xFF {
			return 0, false
		}
		marker := raw[i+1]
		if marker == 0xFF { // fill byte
			i++
			continue
		}
		if marker == 0x01 || (marker >= 0xD0 && marker <= 0xD8) { // no length
			i += 2
			continue
		}
		length := int(binary.BigEndian.Uint16(raw[i+2:]))
		if length < 2 || i+2+length > len(raw) {
			return 0, false
		}
		seg := raw[i+4 : i+2+length]
		switch marker {
		case 0xE0:
			jfif = jfif || (len(seg) >= 5 && string(seg[:5]) == "JFIF\x00")
		case 0xEE:
			if len(seg) >= 12 && string(seg[:5]) == "Adobe" {
				adobe, adobeTransform = true, seg[11]
			}
		case 0xC0, 0xC1, 0xC2:
			if len(seg) < 6 {
				return 0, false
			}
			height, width, n := int64(binary.BigEndian.Uint16(seg[1:])), int64(binary.BigEndian.Uint16(seg[3:])), int(seg[5])
			if (n != 1 && n != 3 && n != 4) || len(seg) < 6+3*n || width < 1 || height < 1 {
				return 0, false
			}
			var hMax, vMax int64
			for c := 0; c < n; c++ {
				h, v := int64(seg[7+3*c]>>4), int64(seg[7+3*c]&0x0F)
				if h < 1 || h > 4 || v < 1 || v > 4 {
					return 0, false
				}
				hMax, vMax = max(hMax, h), max(vMax, v)
			}
			if n == 1 {
				// A single component is never subsampled, whatever it declares.
				hMax, vMax = 1, 1
			}
			mcusX, mcusY := (width+8*hMax-1)/(8*hMax), (height+8*vMax-1)/(8*vMax)
			var samples int64
			for c := 0; c < n; c++ {
				h, v := int64(seg[7+3*c]>>4), int64(seg[7+3*c]&0x0F)
				if n == 1 {
					h, v = 1, 1
				}
				samples += mcusX * h * 8 * mcusY * v * 8
			}
			total := samples
			if marker == 0xC2 {
				total += 4 * samples
			}
			rgb := n == 3 && !jfif && ((adobe && adobeTransform == 0) || (!adobe && seg[6] == 'R' && seg[9] == 'G' && seg[12] == 'B'))
			if n == 4 || rgb {
				total += 4 * pixels
			}
			return total, true
		case 0xDA, 0xD9: // scan data or the end before any frame header
			return 0, false
		}
		i += 2 + length
	}
	return 0, false
}
