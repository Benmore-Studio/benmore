//go:build !cli

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"math"
	"strconv"

	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/model"
	"github.com/pdfcpu/pdfcpu/pkg/pdfcpu/types"
)

// Widget annotation flags (ISO 32000-1, table 165) that keep a widget off the
// page: Hidden and NoView.
const pdfWidgetInvisibleFlags = 2 | 32

// errPDFFormAppearanceMissing refuses a form whose filled values would not
// survive flattening: nothing is drawn for a field without an appearance, so
// the copy would show a blank field and the step would still succeed.
var errPDFFormAppearanceMissing = errors.New("form field appearances are missing; open and save the form in a PDF editor, or fill it with a tool that writes appearances, before flattening")

// What flattening did with one widget.
const (
	pdfWidgetDrawn        = iota // its appearance is drawn on the page
	pdfWidgetBlank               // nothing to show on purpose: hidden, or a button state of Off
	pdfWidgetNoAppearance        // no usable appearance
)

// flattenPDFForms draws every widget's normal appearance into its page's
// content, then removes the widget annotations and the AcroForm, so the copy
// shows the filled values and cannot be edited as a form. A widget without a
// usable appearance (no /AP /N, an /AS naming no state, a hidden widget) draws
// nothing and is removed with the rest, but a form that asks viewers to rebuild
// its appearances (/NeedAppearances true), or a field that holds a value and
// has no appearance to show it, fails with errPDFFormAppearanceMissing instead
// of losing the value. Other annotations stay.
func flattenPDFForms(ctx context.Context, pdf *model.Context) error {
	root, err := pdf.Catalog()
	if err != nil {
		return fmt.Errorf("flatten forms: %w", err)
	}
	var formResources types.Object
	if acro, ok := root.Find("AcroForm"); ok {
		if form, err := pdf.DereferenceDict(acro); err == nil && form != nil {
			formResources, _ = form.Find("DR")
			if need, err := pdf.DereferenceBoolean(form["NeedAppearances"], 0); err == nil && need != nil && need.Value() {
				return errPDFFormAppearanceMissing
			}
		}
	}
	for pageNo := 1; pageNo <= pdf.PageCount; pageNo++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := flattenPDFPageWidgets(ctx, pdf, pageNo, formResources); err != nil {
			return fmt.Errorf("flatten forms on page %d: %w", pageNo, err)
		}
	}
	root.Delete("AcroForm")
	pdf.Form = nil
	return nil
}

func flattenPDFPageWidgets(ctx context.Context, pdf *model.Context, pageNo int, formResources types.Object) error {
	page, _, attrs, err := pdf.PageDict(ctx, pageNo, false)
	if err != nil {
		return err
	}
	if page == nil || attrs == nil {
		return errors.New("missing page dictionary")
	}
	annotsObj, ok := page.Find("Annots")
	if !ok {
		return nil
	}
	annots, err := pdf.DereferenceArray(annotsObj)
	if err != nil {
		return err
	}
	var keep types.Array
	var draw bytes.Buffer
	xobjects := map[string]types.Object{}
	nextID := 0
	// Fresh Resources for this page: the inherited dictionary may be shared
	// with other pages, which must not receive these names.
	resources := types.Dict{}
	if attrs.Resources != nil {
		for k, v := range attrs.Resources {
			resources[k] = v
		}
		if xo, ok := attrs.Resources.Find("XObject"); ok {
			if d, err := pdf.DereferenceDict(xo); err == nil && d != nil {
				for k, v := range d {
					xobjects[k] = v
				}
			}
		}
	}
	for _, annot := range annots {
		d, err := pdf.DereferenceDict(annot)
		if err != nil {
			return err
		}
		if d == nil || d.Subtype() == nil || *d.Subtype() != "Widget" {
			keep = append(keep, annot)
			continue
		}
		ref, cm, status, err := pdfWidgetAppearance(pdf, d, formResources)
		if err != nil {
			return err
		}
		if status == pdfWidgetNoAppearance && pdfWidgetHasValue(pdf, d) {
			return errPDFFormAppearanceMissing
		}
		if status != pdfWidgetDrawn {
			continue
		}
		id := fmt.Sprintf("BmFlat%d", nextID)
		for ; xobjects[id] != nil; id = fmt.Sprintf("BmFlat%d", nextID) {
			nextID++
		}
		nextID++
		xobjects[id] = ref
		fmt.Fprintf(&draw, "q %s %s %s %s %s %s cm /%s Do Q\n", pdfNum(cm[0]), pdfNum(cm[1]), pdfNum(cm[2]), pdfNum(cm[3]), pdfNum(cm[4]), pdfNum(cm[5]), id)
	}
	if len(keep) == len(annots) {
		return nil
	}
	if len(keep) == 0 {
		page.Delete("Annots")
	} else {
		page.Update("Annots", keep)
	}
	if draw.Len() == 0 {
		return nil
	}
	resources["XObject"] = types.Dict(xobjects)
	page.Update("Resources", resources)

	newStream := func(content string) (types.Object, error) {
		sd, err := pdf.NewStreamDictForBuf([]byte(content))
		if err != nil {
			return nil, err
		}
		if err := sd.Encode(); err != nil {
			return nil, err
		}
		ir, err := pdf.IndRefForNewObject(*sd)
		if err != nil {
			return nil, err
		}
		return *ir, nil
	}
	// The page's own content is wrapped in q ... Q so an unbalanced graphics
	// state in it cannot move the appearances.
	var contents types.Array
	drawing := draw.String()
	if existing, ok := page.Find("Contents"); ok {
		open, err := newStream("q\n")
		if err != nil {
			return err
		}
		resolved, err := pdf.Dereference(existing)
		if err != nil {
			return err
		}
		contents = types.Array{open}
		if list, isList := resolved.(types.Array); isList {
			contents = append(contents, list...)
		} else {
			contents = append(contents, existing)
		}
		drawing = "\nQ\n" + drawing
	}
	tail, err := newStream(drawing)
	if err != nil {
		return err
	}
	page.Update("Contents", append(contents, tail))
	return nil
}

// pdfWidgetAppearance returns the widget's normal appearance stream and the
// matrix that places it on the page (ISO 32000-1, 12.5.5, algorithm 8.1: the
// stream's /BBox, mapped through its /Matrix, is fitted to the widget's
// /Rect). The status says whether it was drawn, has nothing to show on purpose
// or has no usable appearance.
func pdfWidgetAppearance(pdf *model.Context, widget types.Dict, formResources types.Object) (ref types.IndirectRef, cm [6]float64, status int, err error) {
	var ok bool
	if flags := widget.IntEntry("F"); flags != nil && *flags&pdfWidgetInvisibleFlags != 0 {
		return ref, cm, pdfWidgetBlank, nil
	}
	apObj, found := widget.Find("AP")
	if !found {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	ap, err := pdf.DereferenceDict(apObj)
	if err != nil || ap == nil {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	normal, found := ap.Find("N")
	if !found {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	resolved, err := pdf.Dereference(normal)
	if err != nil {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	if states, isDict := resolved.(types.Dict); isDict {
		state := widget.NameEntry("AS")
		if state == nil {
			return ref, cm, pdfWidgetNoAppearance, nil
		}
		normal, found = states.Find(*state)
		if !found {
			if *state == "Off" {
				return ref, cm, pdfWidgetBlank, nil
			}
			return ref, cm, pdfWidgetNoAppearance, nil
		}
	}
	ref, isRef := normal.(types.IndirectRef)
	if !isRef {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	stream, _, err := pdf.DereferenceStreamDict(ref)
	if err != nil || stream == nil {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	if sub := stream.Dict.Subtype(); sub != nil && *sub != "Form" {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	rect, rok := pdfNumbers(pdf, widget.ArrayEntry("Rect"), 4)
	bbox, bok := pdfNumbers(pdf, stream.Dict.ArrayEntry("BBox"), 4)
	if !rok || !bok {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	matrix := []float64{1, 0, 0, 1, 0, 0}
	if m := stream.Dict.ArrayEntry("Matrix"); m != nil {
		if matrix, ok = pdfNumbers(pdf, m, 6); !ok {
			return ref, cm, pdfWidgetNoAppearance, nil
		}
	}
	// Bounding box of the transformed /BBox corners.
	minX, minY, maxX, maxY := math.Inf(1), math.Inf(1), math.Inf(-1), math.Inf(-1)
	for _, c := range [][2]float64{{bbox[0], bbox[1]}, {bbox[2], bbox[1]}, {bbox[2], bbox[3]}, {bbox[0], bbox[3]}} {
		x := matrix[0]*c[0] + matrix[2]*c[1] + matrix[4]
		y := matrix[1]*c[0] + matrix[3]*c[1] + matrix[5]
		minX, maxX = math.Min(minX, x), math.Max(maxX, x)
		minY, maxY = math.Min(minY, y), math.Max(maxY, y)
	}
	rx, ry := math.Min(rect[0], rect[2]), math.Min(rect[1], rect[3])
	rw, rh := math.Abs(rect[2]-rect[0]), math.Abs(rect[3]-rect[1])
	if maxX-minX <= 0 || maxY-minY <= 0 || rw <= 0 || rh <= 0 {
		return ref, cm, pdfWidgetNoAppearance, nil
	}
	sx, sy := rw/(maxX-minX), rh/(maxY-minY)
	cm = [6]float64{sx, 0, 0, sy, rx - minX*sx, ry - minY*sy}
	for _, v := range cm {
		if !isFinitePDFStamp(v) {
			return ref, cm, pdfWidgetNoAppearance, nil
		}
	}
	// An appearance without its own /Resources uses the form's defaults.
	if _, has := stream.Dict.Find("Resources"); !has && formResources != nil {
		stream.Dict.Insert("Resources", formResources)
	}
	return ref, cm, pdfWidgetDrawn, nil
}

func pdfNumbers(pdf *model.Context, arr types.Array, n int) ([]float64, bool) {
	if len(arr) != n {
		return nil, false
	}
	out := make([]float64, n)
	for i, o := range arr {
		v, err := pdf.DereferenceNumber(o)
		if err != nil || !isFinitePDFStamp(v) {
			return nil, false
		}
		out[i] = v
	}
	return out, true
}

// pdfNum writes a number for a content stream: plain decimal, never an
// exponent, and no rounding that could turn a small scale into 0.
func pdfNum(v float64) string { return strconv.FormatFloat(v, 'f', -1, 64) }

// pdfWidgetHasValue reports whether the field behind a widget (its own /V or
// the nearest parent's) holds a value a viewer would show.
func pdfWidgetHasValue(pdf *model.Context, widget types.Dict) bool {
	for d, depth := widget, 0; d != nil && depth < 32; depth++ {
		if v, ok := d.Find("V"); ok {
			resolved, err := pdf.Dereference(v)
			if err != nil {
				return true
			}
			switch v := resolved.(type) {
			case types.StringLiteral:
				return string(v) != ""
			case types.HexLiteral:
				return string(v) != ""
			case types.Name:
				return string(v) != "" && string(v) != "Off"
			case types.Array:
				return len(v) > 0
			case nil:
				return false
			default:
				return true
			}
		}
		parent, ok := d.Find("Parent")
		if !ok {
			return false
		}
		next, err := pdf.DereferenceDict(parent)
		if err != nil {
			return true
		}
		d = next
	}
	return false
}
