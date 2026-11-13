package compiler

import (
	"cel.dev/cel-go/cel"
)

type Validation struct {
	Message           string
	MessageExpression cel.Program
	Program           cel.Program
}
