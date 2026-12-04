package campaign

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"regexp"
	"sort"
	"strings"
	"time"
)

const (
	MaxRuleDepth = 8
	MaxRuleNodes = 128
)

var (
	ErrInvalidRule     = errors.New("campaign: invalid segment rule")
	ErrRuleTooComplex  = errors.New("campaign: segment rule is too complex")
	attributeFieldExpr = regexp.MustCompile(`^attributes\.[a-z][a-z0-9_]{0,62}$`)
)

type Operator string

const (
	OpAnd    Operator = "and"
	OpOr     Operator = "or"
	OpNot    Operator = "not"
	OpEqual  Operator = "eq"
	OpNotEq  Operator = "neq"
	OpIn     Operator = "in"
	OpExists Operator = "exists"
	OpPrefix Operator = "prefix"
)

// Rule is a bounded declarative AST. There is intentionally no raw expression,
// SQL fragment, function name, or caller-controlled ordering field.
type Rule struct {
	Op       Operator `json:"op"`
	Field    string   `json:"field,omitempty"`
	Value    string   `json:"value,omitempty"`
	Values   []string `json:"values,omitempty"`
	Children []Rule   `json:"children,omitempty"`
}

type ContactView struct {
	ContactID  string
	ListIDs    []string
	Tags       []string
	Attributes map[string]string
	CreatedAt  time.Time
}

func ParseRule(data []byte) (Rule, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()
	var rule Rule
	if err := decoder.Decode(&rule); err != nil {
		return Rule{}, fmt.Errorf("%w: %v", ErrInvalidRule, err)
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return Rule{}, ErrInvalidRule
	}
	if err := ValidateRule(rule); err != nil {
		return Rule{}, err
	}
	return rule, nil
}

func ValidateRule(rule Rule) error {
	nodes := 0
	var walk func(Rule, int) error
	walk = func(current Rule, depth int) error {
		nodes++
		if depth > MaxRuleDepth || nodes > MaxRuleNodes {
			return ErrRuleTooComplex
		}
		switch current.Op {
		case OpAnd, OpOr:
			if current.Field != "" || current.Value != "" || len(current.Values) != 0 || len(current.Children) < 2 {
				return ErrInvalidRule
			}
		case OpNot:
			if current.Field != "" || current.Value != "" || len(current.Values) != 0 || len(current.Children) != 1 {
				return ErrInvalidRule
			}
		case OpEqual, OpNotEq, OpPrefix:
			if !validField(current.Field) || current.Value == "" || len(current.Values) != 0 || len(current.Children) != 0 {
				return ErrInvalidRule
			}
		case OpIn:
			if !validField(current.Field) || current.Value != "" || len(current.Values) == 0 || len(current.Values) > 100 || len(current.Children) != 0 {
				return ErrInvalidRule
			}
		case OpExists:
			if !validField(current.Field) || current.Value != "" || len(current.Values) != 0 || len(current.Children) != 0 {
				return ErrInvalidRule
			}
		default:
			return ErrInvalidRule
		}
		if hasDuplicateStrings(current.Values) {
			return ErrInvalidRule
		}
		for _, child := range current.Children {
			if err := walk(child, depth+1); err != nil {
				return err
			}
		}
		return nil
	}
	return walk(rule, 1)
}

func Match(rule Rule, contact ContactView) (bool, error) {
	if err := ValidateRule(rule); err != nil {
		return false, err
	}
	return matchValidated(rule, contact)
}

func matchValidated(rule Rule, contact ContactView) (bool, error) {
	switch rule.Op {
	case OpAnd:
		for _, child := range rule.Children {
			matched, err := matchValidated(child, contact)
			if err != nil || !matched {
				return false, err
			}
		}
		return true, nil
	case OpOr:
		for _, child := range rule.Children {
			matched, err := matchValidated(child, contact)
			if err != nil {
				return false, err
			}
			if matched {
				return true, nil
			}
		}
		return false, nil
	case OpNot:
		matched, err := matchValidated(rule.Children[0], contact)
		return !matched, err
	}
	values := contactValues(rule.Field, contact)
	switch rule.Op {
	case OpExists:
		return len(values) > 0, nil
	case OpEqual, OpNotEq:
		matched := contains(values, rule.Value)
		if rule.Op == OpNotEq {
			matched = !matched
		}
		return matched, nil
	case OpIn:
		for _, value := range values {
			if contains(rule.Values, value) {
				return true, nil
			}
		}
		return false, nil
	case OpPrefix:
		for _, value := range values {
			if strings.HasPrefix(value, rule.Value) {
				return true, nil
			}
		}
		return false, nil
	default:
		return false, ErrInvalidRule
	}
}

func Evaluate(rule Rule, contacts []ContactView) ([]string, error) {
	if err := ValidateRule(rule); err != nil {
		return nil, err
	}
	matched := make([]string, 0)
	seen := make(map[string]struct{}, len(contacts))
	for _, contact := range contacts {
		if contact.ContactID == "" {
			return nil, ErrInvalidRule
		}
		if _, duplicate := seen[contact.ContactID]; duplicate {
			return nil, ErrInvalidRule
		}
		seen[contact.ContactID] = struct{}{}
		ok, err := matchValidated(rule, contact)
		if err != nil {
			return nil, err
		}
		if ok {
			matched = append(matched, contact.ContactID)
		}
	}
	sort.Strings(matched)
	return matched, nil
}

func validField(field string) bool {
	switch field {
	case "contact_id", "list_id", "tag", "created_at":
		return true
	default:
		return attributeFieldExpr.MatchString(field)
	}
}

func contactValues(field string, contact ContactView) []string {
	switch field {
	case "contact_id":
		return []string{contact.ContactID}
	case "list_id":
		return contact.ListIDs
	case "tag":
		return contact.Tags
	case "created_at":
		if contact.CreatedAt.IsZero() {
			return nil
		}
		return []string{contact.CreatedAt.UTC().Format(time.RFC3339Nano)}
	default:
		if attributeFieldExpr.MatchString(field) {
			value, found := contact.Attributes[strings.TrimPrefix(field, "attributes.")]
			if found {
				return []string{value}
			}
		}
		return nil
	}
}

func contains(values []string, wanted string) bool {
	for _, value := range values {
		if value == wanted {
			return true
		}
	}
	return false
}

func hasDuplicateStrings(values []string) bool {
	seen := make(map[string]struct{}, len(values))
	for _, value := range values {
		if value == "" {
			return true
		}
		if _, found := seen[value]; found {
			return true
		}
		seen[value] = struct{}{}
	}
	return false
}
