package globalcontext

import (
	"cel.dev/cel-go/common/types"
)

var ContextType = types.NewOpaqueType("globalcontext.Context")

type ContextInterface interface {
	GetGlobalReference(string, string) (any, error)
}

type Context struct {
	ContextInterface
}
