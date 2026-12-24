//go:build !cli

package main

import (
	"math"
	"strconv"
	"strings"

	sqlite3 "github.com/mattn/go-sqlite3"
)

// The SQLite this binary carries is built without SQLITE_ENABLE_MATH_FUNCTIONS,
// so the framework registers the common ones on every connection under SQLite's
// names. As there, an argument that is NULL or no number, and a result that is
// not a number (sqrt(-1)), give NULL.
var (
	sqliteMath1 = map[string]func(float64) float64{
		"sqrt": math.Sqrt,
		"sin":  math.Sin, "cos": math.Cos, "tan": math.Tan,
		"asin": math.Asin, "acos": math.Acos, "atan": math.Atan,
		"radians": func(x float64) float64 { return x * (math.Pi / 180) },
		"degrees": func(x float64) float64 { return x * (180 / math.Pi) },
	}
	sqliteMath2 = map[string]func(a, b float64) float64{
		"atan2": math.Atan2, "pow": math.Pow, "power": math.Pow,
	}
)

func registerMathFunctions(conn *sqlite3.SQLiteConn) error {
	for name, f := range sqliteMath1 {
		if err := conn.RegisterFunc(name, func(x any) any {
			a, ok := sqliteNumber(x)
			if !ok {
				return nil
			}
			return f(a)
		}, true); err != nil {
			return err
		}
	}
	for name, f := range sqliteMath2 {
		if err := conn.RegisterFunc(name, func(x, y any) any {
			a, okA := sqliteNumber(x)
			b, okB := sqliteNumber(y)
			if !okA || !okB {
				return nil
			}
			return f(a, b)
		}, true); err != nil {
			return err
		}
	}
	return conn.RegisterFunc("pi", func() float64 { return math.Pi }, true)
}

// sqliteNumber reads a value as SQLite's numeric affinity does: a number, or
// text that is one from end to end.
func sqliteNumber(value any) (float64, bool) {
	switch v := value.(type) {
	case int64:
		return float64(v), true
	case float64:
		return v, true
	case string:
		text := strings.Trim(v, " \t\n\v\f\r")
		if text == "" || strings.Trim(text, "0123456789+-.eE") != "" {
			return 0, false // ParseFloat also takes inf, nan and hexadecimal
		}
		n, err := strconv.ParseFloat(text, 64)
		return n, err == nil || math.IsInf(n, 0)
	}
	return 0, false
}
