package jsonx

// Construction helpers for building report/record Values. Insertion order is
// irrelevant for objects (the canonicalizer sorts members), but array order is
// preserved exactly as built.

// Obj builds an *Object from alternating key/value pairs.
func Obj(pairs ...any) *Object {
	o := &Object{}
	for i := 0; i+1 < len(pairs); i += 2 {
		k := pairs[i].(string)
		v := pairs[i+1].(Value)
		// Last write wins for repeated keys; callers should not repeat keys.
		replaced := false
		for j, ek := range o.Keys {
			if ek == k {
				o.Vals[j] = v
				replaced = true
				break
			}
		}
		if !replaced {
			o.Keys = append(o.Keys, k)
			o.Vals = append(o.Vals, v)
		}
	}
	return o
}

// Arr builds an *Array.
func Arr(items ...Value) *Array {
	a := &Array{}
	a.Items = append(a.Items, items...)
	return a
}

// Str returns a string Value.
func Str(s string) Value { return s }

// Int returns an integer Value.
func Int(n int64) Value { return n }

// Bool returns a bool Value.
func Bool(b bool) Value { return b }

// Null is the JSON null Value.
var Null Value = nil

// Clone deep-copies v.
func Clone(v Value) Value {
	switch t := v.(type) {
	case *Array:
		a := &Array{}
		for _, it := range t.Items {
			a.Items = append(a.Items, Clone(it))
		}
		return a
	case *Object:
		o := &Object{}
		for i := range t.Keys {
			o.Keys = append(o.Keys, t.Keys[i])
			o.Vals = append(o.Vals, Clone(t.Vals[i]))
		}
		return o
	default:
		return v
	}
}

// GetPath walks a dotted-free path of object keys; returns nil, false when any
// key is missing or an intermediate value is not an object.
func GetPath(v Value, keys ...string) (Value, bool) {
	cur := v
	for _, k := range keys {
		o, ok := cur.(*Object)
		if !ok {
			return nil, false
		}
		cur, ok = o.Get(k)
		if !ok {
			return nil, false
		}
	}
	return cur, true
}

// Delete removes key from o if present.
func Delete(o *Object, key string) {
	for i, k := range o.Keys {
		if k == key {
			o.Keys = append(o.Keys[:i:i], o.Keys[i+1:]...)
			o.Vals = append(o.Vals[:i:i], o.Vals[i+1:]...)
			return
		}
	}
}
