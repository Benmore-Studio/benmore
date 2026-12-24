//go:build !cli

package main

import (
	"fmt"
	"net/http"
	"slices"
	"strings"
)

// ignoredFieldsHeader names the submitted body fields that are no column of
// the table. Auto-CRUD drops them; without the header a create would answer
// 201 with no sign of it, and a typo (`titel`, `qty` for `quantity`) would
// save the row without the value.
// The header sits beside X-Stripped-Fields (protected columns); fields
// starting with "_" are framework parameters, and query parameters are not
// body fields.
const ignoredFieldsHeader = "X-Ignored-Fields"

func setIgnoredFieldsHeader(w http.ResponseWriter, r *http.Request, submitted []string, cols []Column) {
	query := r.URL.Query()
	ignored := slices.DeleteFunc(unknownFields(submitted, cols), query.Has)
	if len(ignored) > 0 {
		w.Header().Set(ignoredFieldsHeader, strings.Join(ignored, ","))
	}
}

// unknownFields returns, sorted and unique, the submitted names that are no
// column of the table.
func unknownFields(submitted []string, cols []Column) []string {
	var unknown []string
	for _, name := range submitted {
		if name != "" && !strings.HasPrefix(name, "_") && !columnNamed(cols, name) {
			unknown = append(unknown, name)
		}
	}
	slices.Sort(unknown)
	return slices.Compact(unknown)
}

// droppedFieldsMax bounds the names a bulk answer lists: each item names its
// own, so the list has no other limit.
const droppedFieldsMax = 100

// droppedFields collects, over the items of a batch, an ingest or a
// transaction, the submitted fields the write did not store: stripped
// (columns a client never writes) and ignored (no column of the table, or an
// unchanged mask). A bulk answer carries both lists in the headers a single
// write uses and in its body.
type droppedFields struct{ stripped, ignored []string }

func (d *droppedFields) add(prefix string, stripped, ignored []string) {
	d.stripped = addDroppedNames(d.stripped, prefix, stripped)
	d.ignored = addDroppedNames(d.ignored, prefix, ignored)
}

func addDroppedNames(list []string, prefix string, names []string) []string {
	for _, name := range names {
		if name = prefix + name; len(list) < droppedFieldsMax && !slices.Contains(list, name) {
			list = append(list, name)
		}
	}
	slices.Sort(list)
	return list
}

// answer puts the lists into body and the headers; call it before the status
// line is written.
func (d *droppedFields) answer(w http.ResponseWriter, body map[string]any) {
	if len(d.stripped) > 0 {
		w.Header().Set("X-Stripped-Fields", strings.Join(d.stripped, ","))
		body["stripped_fields"] = d.stripped
	}
	if len(d.ignored) > 0 {
		w.Header().Set(ignoredFieldsHeader, strings.Join(d.ignored, ","))
		body["ignored_fields"] = d.ignored
	}
}

// bulkCreateDropped returns the fields of one bulk create item that are not
// stored, by the rule a single create names them (handleCreate). A bulk path
// always takes the tenant from the session, an admin's included, so a key
// that names another tenant is one of them.
func bulkCreateDropped(app *App, table string, session *Session, plan *insertPlan, item map[string]any) (stripped, ignored []string) {
	for name, value := range item {
		isKey := app.Group != nil && identIs(name, app.Group.Key)
		switch {
		case name == "" || strings.HasPrefix(name, "_") || identIs(name, "id") || !columnNamed(plan.cols, name):
		case isKey:
			if text := strings.TrimSpace(valueText(value)); value != nil && text != "" && (session == nil || !session.EffectiveHasGroup() || text != session.EffectiveGroupID()) {
				stripped = append(stripped, name)
			}
		case identIs(name, "user_id"):
			if value != nil && ownerOrTenantReplaced(session, name, valueText(value), false) {
				stripped = append(stripped, name)
			}
		case plan.protected.has(name) || workflowCreateStateRefused(app, table, name, value):
			stripped = append(stripped, name)
		}
	}
	return stripped, unknownFields(mapKeys(item), plan.cols)
}

// noFieldsBody is the 400 of an update that names no column it may write: the
// fields it dropped, by reason, and what to send instead. The writable
// columns are listed only to a caller who may read the table, whose rows
// already show them.
func noFieldsBody(app *App, table, id string, session *Session, cols []Column, message string, stripped, ignored []string) map[string]any {
	body := map[string]any{"error": message}
	var hints []string
	if len(stripped) > 0 {
		body["stripped_fields"] = stripped
		hints = append(hints, strippedUpdateHint(app, table, id, stripped))
	}
	if len(ignored) > 0 {
		body["ignored_fields"] = ignored
		hint := fmt.Sprintf("%s: no such column on %s; send the column names of the schema, in snake_case", strings.Join(ignored, ", "), table)
		if names := writableColumnNames(app, table, session, cols); len(names) > 0 {
			hint += ". An update may write: " + strings.Join(names, ", ")
		}
		hints = append(hints, hint)
	}
	if len(hints) > 0 {
		body["hint"] = strings.Join(hints, "; ")
	}
	return withRefusalDocs(body, refusalNoFields)
}

// writableColumnNames lists the columns an update may write, without hidden
// and command-owned ones; nil for a caller who may not read the table.
func writableColumnNames(app *App, table string, session *Session, cols []Column) []string {
	if !SessionCanAccessTable(app, table, OpRead, session) {
		return nil
	}
	protected := protectedFields(protectedUpdateFields(app, table))
	var names []string
	for _, c := range cols {
		if !c.PK && !protected.has(c.Name) && !apiHiddenColumn(app, table, c.Name) && ownedFieldViolation(app, table, c.Name) == nil {
			names = append(names, c.Name)
		}
	}
	return names
}

// unsetTenantHeader names the tenant key an admin's create left empty. An
// admin who has not stepped into a tenant belongs to none, so the row is
// stored without one and no member of any tenant sees it.
const unsetTenantHeader = "X-Unset-Tenant-Key"

func nameUnsetTenant(w http.ResponseWriter, app *App, table string, session *Session, stored map[string]any) {
	if session == nil || !session.IsAdminBypass() || !memberOfTenantKeyed(app, table) {
		return
	}
	key, ok := schemaColumnName(app, table, app.Group.Key)
	if !ok {
		return
	}
	if value, read := stored[key]; read && (value == nil || strings.TrimSpace(valueText(value)) == "") {
		w.Header().Set(unsetTenantHeader, key)
	}
}

// addIgnoredFields adds names to X-Ignored-Fields, keeping the list sorted and
// unique. An update also names there the encrypted fields it did not write
// because the value was the mask the caller reads (crud_masked_echo.go).
func addIgnoredFields(w http.ResponseWriter, names []string) {
	if len(names) == 0 {
		return
	}
	all := append([]string(nil), names...)
	if existing := w.Header().Get(ignoredFieldsHeader); existing != "" {
		all = append(all, strings.Split(existing, ",")...)
	}
	slices.Sort(all)
	w.Header().Set(ignoredFieldsHeader, strings.Join(slices.Compact(all), ","))
}

// ignoredParamsHeader names the query parameters a list did not apply: a
// filter on a column the table does not have, or an operator it does not
// know. `?stauts=active` (for status) answers every row the caller may
// read, as if the filter had matched them all; the header is the sign that
// it was not applied. extra adds the reserved parameters the caller found
// unapplied: sort keys (resolveAPIListSort) and `include=<entry>` for an
// include entry that expands nothing (ignoredIncludeEntries).
const ignoredParamsHeader = "X-Ignored-Params"

// It reports true when it answered the request itself (answerIgnoredParams).
func answerIgnoredListParams(w http.ResponseWriter, r *http.Request, allowed map[string]bool, extra ...string) bool {
	ignored := append([]string(nil), extra...)
	for key := range r.URL.Query() {
		switch {
		case key == "" || strings.HasPrefix(key, "_") || apiFilterReservedParam(key):
			continue
		case key == "count" || key == "count_only":
			continue
		case key == listCollateParam && !allowed[key]:
			continue // a sort parameter: resolveAPIListSort reports it
		}
		if col, _ := splitAPIFilterKey(key); col != "" && allowed[col] {
			continue
		}
		ignored = append(ignored, key)
	}
	return answerIgnoredParams(w, r, ignored)
}

// strictParam makes a read refuse the parameters it would leave unapplied.
const strictParam = "_strict"

// answerIgnoredParams sets X-Ignored-Params to the sorted, de-duplicated
// names, or leaves it unset when there are none. For a request with
// `?_strict=1` it answers 400 naming them instead and reports true.
func answerIgnoredParams(w http.ResponseWriter, r *http.Request, ignored []string) bool {
	if len(ignored) == 0 {
		return false
	}
	ignored = slices.Clone(ignored)
	slices.Sort(ignored)
	ignored = slices.Compact(ignored)
	w.Header().Set(ignoredParamsHeader, strings.Join(ignored, ","))
	if !isTruthyQuery(r, strictParam) {
		return false
	}
	httpJSON(w, http.StatusBadRequest, withRefusalDocs(map[string]any{
		"error":          refusalUnknownParams,
		"message":        "This request does not apply: " + strings.Join(ignored, ", ") + ". Without _strict the answer would leave them out.",
		"ignored_params": ignored,
	}, refusalUnknownParams))
	return true
}
