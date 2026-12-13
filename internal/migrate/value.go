package migrate

import (
	"reflect"
	"strconv"
	"strings"
	"unicode/utf8"
)

// inputValue returns the value in (a *directory.UserInput or
// *directory.GroupInput) gives a field, named as the directory names it
// in a refusal: the attribute of a built-in field or the name of a
// custom field. It returns "" for a field without one value.
func inputValue(in any, field string) string {
	v := reflect.ValueOf(in)
	if field == "" || v.Kind() != reflect.Pointer || v.IsNil() || v.Elem().Kind() != reflect.Struct {
		return ""
	}
	v = v.Elem()
	t := v.Type()
	for i := range t.NumField() {
		name, _, _ := strings.Cut(t.Field(i).Tag.Get("json"), ",")
		if name == "" || name == "fields" || !strings.EqualFold(name, field) {
			continue
		}
		f := v.Field(i)
		if f.Kind() == reflect.Pointer {
			if f.IsNil() {
				return ""
			}
			f = f.Elem()
		}
		switch f.Kind() { //nolint:exhaustive // only texts and numbers name one value
		case reflect.String:
			return f.String()
		case reflect.Int64:
			return strconv.FormatInt(f.Int(), 10)
		}
		return ""
	}
	if f := v.FieldByName("Fields"); f.IsValid() {
		if m, ok := f.Interface().(map[string][]string); ok {
			for k, vs := range m {
				if strings.EqualFold(k, field) && len(vs) == 1 {
					return vs[0]
				}
			}
		}
	}
	return ""
}

// clip bounds a value a report repeats to MaxValue bytes of valid UTF-8.
func clip(s string) string {
	if len(s) <= MaxValue {
		return s
	}
	s = s[:MaxValue]
	for !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}
