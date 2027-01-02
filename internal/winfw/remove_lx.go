//go:build windows

package winfw

import (
	"errors"
	"fmt"
	"runtime"
	"strings"

	"github.com/sagernet/sing/common"

	"github.com/go-ole/go-ole"
	"github.com/go-ole/go-ole/oleutil"
	"golang.org/x/sys/windows"
)

// lx: SPEC 228. FirewallRulesRemove removes the rules that remove approves and
// returns them. Only rules whose name passes named are read in full and shown
// to remove. Of the fields of FWRule it fills Name, ApplicationName, Protocol,
// Direction, Action and Enabled.
//
// Windows removes a rule by name and does not say which one goes when several
// share it. So a name is removed only if every rule that carries it is
// approved.
//
// Removing many rules takes seconds, so remove is asked twice: while the rules
// are listed and again right before the removal.
//
// A rule that cannot be removed does not stop the others; the error is that of
// the first one.
func FirewallRulesRemove(named func(name string) bool, remove func(rule FWRule) bool) ([]FWRule, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()

	u, fwPolicy, err := firewallAPIInit()
	if err != nil {
		return nil, err
	}
	defer firewallAPIRelease(u, fwPolicy)

	unknownRules, err := oleutil.GetProperty(fwPolicy, "Rules")
	if err != nil {
		return nil, fmt.Errorf("failed to get Rules: %w", err)
	}
	defer unknownRules.Clear()
	rules := unknownRules.ToIDispatch()
	if rules == nil {
		return nil, errors.New("failed to get Rules: not an object")
	}

	type sameName struct {
		rules []FWRule
		keep  bool
	}
	var names []*sameName
	byName := make(map[string]*sameName)
	err = oleutil.ForEach(rules, func(itemRaw *ole.VARIANT) error {
		defer itemRaw.Clear()
		item := itemRaw.ToIDispatch()
		if item == nil {
			return errors.New("item is not an object")
		}
		name, err := ruleProperty[string](item, "Name")
		if err != nil {
			return err
		}
		if !named(name) {
			return nil
		}
		rule, err := readRule(item, name)
		if err != nil {
			return err
		}
		key := strings.ToLower(name)
		group := byName[key]
		if group == nil {
			group = new(sameName)
			byName[key] = group
			names = append(names, group)
		}
		group.rules = append(group.rules, rule)
		group.keep = group.keep || !remove(rule)
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("failed to read Rules: %w", err)
	}

	var (
		removed  []FWRule
		firstErr error
	)
	for _, group := range names {
		if group.keep || !common.All(group.rules, remove) {
			continue
		}
		for _, rule := range group.rules {
			_, err = oleutil.CallMethod(rules, "Remove", rule.Name)
			if err != nil {
				if firstErr == nil {
					firstErr = fmt.Errorf("%s: %w", rule.Name, removeError(err))
				}
				break
			}
			removed = append(removed, rule)
		}
	}
	return removed, firstErr
}

// removeError takes the reason out of a COM error, which itself says only
// "Exception occurred".
func removeError(err error) error {
	var oleError *ole.OleError
	if !errors.As(err, &oleError) {
		return err
	}
	exception, isException := oleError.SubError().(ole.EXCEPINFO)
	if !isException || exception.SCODE() == 0 {
		return err
	}
	return windows.Errno(exception.SCODE())
}

func readRule(item *ole.IDispatch, name string) (rule FWRule, err error) {
	rule.Name = name
	rule.ApplicationName, err = ruleProperty[string](item, "ApplicationName")
	if err != nil {
		return
	}
	rule.Protocol, err = ruleProperty[int32](item, "Protocol")
	if err != nil {
		return
	}
	rule.Direction, err = ruleProperty[int32](item, "Direction")
	if err != nil {
		return
	}
	rule.Action, err = ruleProperty[int32](item, "Action")
	if err != nil {
		return
	}
	rule.Enabled, err = ruleProperty[bool](item, "Enabled")
	return
}

// ruleProperty gives the zero value for a property that is not set.
func ruleProperty[T any](item *ole.IDispatch, property string) (T, error) {
	var empty T
	result, err := oleutil.GetProperty(item, property)
	if err != nil {
		return empty, fmt.Errorf("failed to get Property (%s) of Rule: %w", property, err)
	}
	defer result.Clear()
	value, _ := result.Value().(T)
	return value, nil
}
