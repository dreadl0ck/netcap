package filter

import (
	"errors"
	"fmt"

	"github.com/expr-lang/expr/ast"
	"github.com/expr-lang/expr/parser"
)

const maxInteractiveExpression = 4096

// CheckInteractive refuses expressions whose cost for a single record is out
// of proportion to their length. An evaluation cannot be interrupted, so
// expressions of untrusted visitors have to pass this check first.
func CheckInteractive(expression string) error {
	if len(expression) > maxInteractiveExpression {
		return fmt.Errorf("filter exceeds %d bytes", maxInteractiveExpression)
	}
	tree, err := parser.Parse(expression)
	if err != nil {
		return err
	}
	check := &interactiveCheck{}
	ast.Walk(&tree.Node, check)
	return check.err
}

type interactiveCheck struct {
	inside bool
	err    error
}

func (c *interactiveCheck) Visit(node *ast.Node) {
	switch n := (*node).(type) {
	case *ast.BinaryNode:
		if n.Operator == ".." {
			c.err = errors.New("ranges are not allowed in filters")
		}
	case *ast.PredicateNode:
		if c.inside {
			c.err = errors.New("nested predicates are not allowed in filters")
			return
		}
		inner := &interactiveCheck{inside: true}
		ast.Walk(&n.Node, inner)
		if inner.err != nil {
			c.err = inner.err
		}
	}
}
