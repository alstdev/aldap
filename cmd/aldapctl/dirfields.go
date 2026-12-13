package main

// This file: the custom fields of the own directory (SPEC §25.5, §29.3):
// dir field list|show|add|set|delete|restore.

import (
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"aldap/internal/directory"
)

// fieldAttrs are the --attr names of a field definition.
var fieldAttrs = []string{"kind", "type", "label_en", "label_uk", "multi", "required", "unique", "max_length", "personal", "self_service"}

// fieldBody turns --attr NAME=VALUE into a field definition; labels of a
// change keep the label not given from cur.
func fieldBody(list []string, cur *directory.Field) (map[string]any, error) {
	body := map[string]any{}
	var labels *directory.Labels
	for _, a := range list {
		name, value, ok := strings.Cut(a, "=")
		if !ok || !slices.Contains(fieldAttrs, name) {
			return nil, usagef("--attr %s: want NAME=VALUE with NAME one of: %s", name, strings.Join(fieldAttrs, ", "))
		}
		if _, dup := body[name]; dup {
			return nil, usagef("--attr %s: given twice", name)
		}
		switch name {
		case "kind", "type":
			body[name] = value
		case "label_en", "label_uk":
			if labels == nil {
				labels = &directory.Labels{}
				if cur != nil {
					*labels = cur.Labels
				}
			}
			if name == "label_en" {
				labels.EN = value
			} else {
				labels.UK = value
			}
		case "max_length":
			n, err := strconv.Atoi(value)
			if err != nil {
				return nil, usagef("--attr max_length: want a number")
			}
			body[name] = n
		default:
			b, err := strconv.ParseBool(value)
			if err != nil {
				return nil, usagef("--attr %s: want true or false", name)
			}
			body[name] = b
		}
	}
	if labels != nil {
		body["labels"] = labels
	}
	return body, nil
}

// confirmCount reports the number of entries an answer asks to confirm.
func confirmCount(err error) (int, bool) {
	var ae *apiError
	if errors.As(err, &ae) && ae.Status == http.StatusConflict && ae.Code == "confirm" {
		return ae.Count, true
	}
	return 0, false
}

func cmdDirFieldList(s *session, _ []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	var l dirList[directory.Field]
	if err := c.getJSON(s.ctx(), "/v1/dir/fields", &l); err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(nonEmpty(l.Items))
	}
	if len(l.Items) == 0 {
		fmt.Fprintln(s.out(), "no custom fields")
		return nil
	}
	tw := table(s.out())
	fmt.Fprintln(tw, "NAME\tKIND\tTYPE\tRULES\tENTRIES\tSTATE")
	for _, f := range l.Items {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%s\n", f.Name, f.Kind, f.Type, dash(rules(f)), f.Entries, yesNo(f.Deleted != nil, "deleted", "active"))
	}
	return tw.Flush()
}

// rules names the rules of a field.
func rules(f directory.Field) string {
	var r []string
	for _, c := range []struct {
		on   bool
		name string
	}{{f.Multi, "multi"}, {f.Required, "required"}, {f.Unique, "unique"}, {f.Personal, "personal"}, {f.SelfService, "self_service"}} {
		if c.on {
			r = append(r, c.name)
		}
	}
	if f.MaxLength > 0 {
		r = append(r, "max "+strconv.Itoa(f.MaxLength))
	}
	return strings.Join(r, ", ")
}

func (c *client) dirField(s *session, name string) (directory.Field, error) {
	var f directory.Field
	return f, c.getJSON(s.ctx(), "/v1/dir/fields/"+url.PathEscape(name), &f)
}

func cmdDirFieldShow(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	f, err := c.dirField(s, args[0])
	if err != nil {
		return err
	}
	if s.o.json {
		return s.printJSON(f)
	}
	rows := [][2]string{
		{"name", f.Name}, {"kind", f.Kind}, {"type", f.Type}, {"label_en", f.Labels.EN}, {"label_uk", f.Labels.UK},
		{"rules", dash(rules(f))}, {"entries", strconv.Itoa(f.Entries)},
	}
	if f.Deleted != nil {
		rows = append(rows, [2]string{"deleted", fmtTime(*f.Deleted)})
	}
	return s.printEntry(nil, rows, stamps(fmtTime(f.Created), fmtTime(f.Modified), f.Version))
}

func cmdDirFieldAdd(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	body, err := fieldBody(s.o.attrList, nil)
	if err != nil {
		return err
	}
	body["name"] = args[0]
	if err := s.confirm("create field " + args[0]); err != nil {
		return err
	}
	var f directory.Field
	if err := c.sendJSON(s.ctx(), http.MethodPost, "/v1/dir/fields", body, &f); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "created field %s (%s, %s)\n", f.Name, f.Kind, f.Type)
	return nil
}

func cmdDirFieldSet(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	cur, err := c.dirField(s, args[0])
	if err != nil {
		return err
	}
	body, err := fieldBody(s.o.attrList, &cur)
	if err != nil {
		return err
	}
	if len(body) == 0 {
		return usagef("nothing to change: give --attr")
	}
	body["version"] = cur.Version
	if err := s.confirm("change field " + cur.Name); err != nil {
		return err
	}
	path := "/v1/dir/fields/" + url.PathEscape(cur.Name)
	var f directory.Field
	err = c.sendJSON(s.ctx(), http.MethodPatch, path, body, &f)
	if n, ok := confirmCount(err); ok {
		if err := s.confirm(fmt.Sprintf("convert the values of %d entries to the type %v", n, body["type"])); err != nil {
			return err
		}
		body["confirm"] = n
		err = c.sendJSON(s.ctx(), http.MethodPatch, path, body, &f)
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "field %s (version %d)\n", f.Name, f.Version)
	return nil
}

func cmdDirFieldDelete(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("delete field " + args[0]); err != nil {
		return err
	}
	path := "/v1/dir/fields/" + url.PathEscape(args[0])
	var f directory.Field
	err = c.sendJSON(s.ctx(), http.MethodDelete, path, nil, nil)
	if n, ok := confirmCount(err); ok {
		if err := s.confirm(fmt.Sprintf("%d entries have values of field %s: mark it deleted (the values are kept and the field can be restored)", n, args[0])); err != nil {
			return err
		}
		if err := c.sendJSON(s.ctx(), http.MethodDelete, path+"?confirm="+strconv.Itoa(n), nil, &f); err != nil {
			return err
		}
		fmt.Fprintf(s.out(), "field %s is marked deleted; %d entries keep their values: dir field restore %s brings it back\n", f.Name, n, f.Name)
		return nil
	}
	if err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "field %s deleted\n", args[0])
	return nil
}

func cmdDirFieldRestore(s *session, args []string) error {
	c, err := s.client()
	if err != nil {
		return err
	}
	if err := s.confirm("restore field " + args[0]); err != nil {
		return err
	}
	var f directory.Field
	if err := c.sendJSON(s.ctx(), http.MethodPost, "/v1/dir/fields/"+url.PathEscape(args[0])+"/restore", nil, &f); err != nil {
		return err
	}
	fmt.Fprintf(s.out(), "field %s restored with the values of %d entries\n", f.Name, f.Entries)
	return nil
}
