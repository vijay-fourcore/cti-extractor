// Package eval provides the paper's evaluation metrics for CTI extraction quality:
// IOC selection F1, categorical-attribute accuracy/balanced-accuracy/macro-precision,
// abstention (excess-None / speculation), and knowledge-graph structural metrics.
//
// The metric functions are pure and deterministic; ground truth is user-authored (see
// testdata/sample and cmd/eval).
package eval

import (
	"strings"

	"github.com/vijay-fourcore/cti-extractor/pkg/graph"
)

type PRF struct {
	Precision float64
	Recall    float64
	F1        float64
}

// SetF1 computes precision/recall/F1 treating predicted and expected as case-insensitive sets.
func SetF1(predicted, expected []string) PRF {
	pred := toSet(predicted)
	exp := toSet(expected)
	tp := 0
	for k := range pred {
		if _, ok := exp[k]; ok {
			tp++
		}
	}
	var prf PRF
	if len(pred) > 0 {
		prf.Precision = float64(tp) / float64(len(pred))
	}
	if len(exp) > 0 {
		prf.Recall = float64(tp) / float64(len(exp))
	}
	if prf.Precision+prf.Recall > 0 {
		prf.F1 = 2 * prf.Precision * prf.Recall / (prf.Precision + prf.Recall)
	}
	return prf
}

// LabelPair is one predicted/truth categorical attribute value (e.g. usage = "C2").
type LabelPair struct {
	Pred  string
	Truth string
}

// Accuracy = fraction of instances where the predicted label equals the truth label.
func Accuracy(pairs []LabelPair) float64 {
	correct := 0
	for _, p := range pairs {
		if eqLabel(p.Pred, p.Truth) {
			correct++
		}
	}
	return ratio(correct, len(pairs))
}

// BalancedAccuracy = mean per-truth-class recall (counters class imbalance).
func BalancedAccuracy(pairs []LabelPair) float64 {
	total := map[string]int{}
	hit := map[string]int{}
	for _, p := range pairs {
		t := norm(p.Truth)
		total[t]++
		if eqLabel(p.Pred, p.Truth) {
			hit[t]++
		}
	}
	return macroMean(hit, total)
}

// MacroPrecision = mean per-predicted-class precision.
func MacroPrecision(pairs []LabelPair) float64 {
	total := map[string]int{}
	hit := map[string]int{}
	for _, p := range pairs {
		pr := norm(p.Pred)
		total[pr]++
		if eqLabel(p.Pred, p.Truth) {
			hit[pr]++
		}
	}
	return macroMean(hit, total)
}

// FDR (excess abstention): of instances with a real truth label, the fraction predicted "None".
func FDR(pairs []LabelPair) float64 {
	denom, num := 0, 0
	for _, p := range pairs {
		if !isNone(p.Truth) {
			denom++
			if isNone(p.Pred) {
				num++
			}
		}
	}
	return ratio(num, denom)
}

// FNR (speculation): of truly-"None" instances, the fraction predicted a concrete label.
func FNR(pairs []LabelPair) float64 {
	denom, num := 0, 0
	for _, p := range pairs {
		if isNone(p.Truth) {
			denom++
			if !isNone(p.Pred) {
				num++
			}
		}
	}
	return ratio(num, denom)
}

// StructuralIntegrity = fraction of Step nodes attached to a Playbook via HAS_STEP (no orphans).
func StructuralIntegrity(g graph.Graph) float64 {
	attached := map[string]bool{}
	for _, e := range g.Edges {
		if e.Rel == graph.RelHasStep {
			attached[e.To] = true
		}
	}
	steps, ok := 0, 0
	for _, n := range g.Nodes {
		if n.Type == graph.TypeStep {
			steps++
			if attached[n.ID] {
				ok++
			}
		}
	}
	return ratio(ok, steps)
}

// IOCIntegrationDensity = INVOLVES edges per IOC node (how well IOCs are wired into steps).
func IOCIntegrationDensity(g graph.Graph) float64 {
	iocs := 0
	for _, n := range g.Nodes {
		if n.Type == graph.TypeInfrastructure || n.Type == graph.TypeHash {
			iocs++
		}
	}
	involves := 0
	for _, e := range g.Edges {
		if e.Rel == graph.RelInvolves {
			involves++
		}
	}
	return ratio(involves, iocs)
}

func toSet(xs []string) map[string]struct{} {
	m := make(map[string]struct{}, len(xs))
	for _, x := range xs {
		if x = norm(x); x != "" {
			m[x] = struct{}{}
		}
	}
	return m
}

func macroMean(hit, total map[string]int) float64 {
	if len(total) == 0 {
		return 0
	}
	var sum float64
	for c, n := range total {
		sum += ratio(hit[c], n)
	}
	return sum / float64(len(total))
}

func eqLabel(a, b string) bool { return norm(a) == norm(b) }
func norm(s string) string     { return strings.ToLower(strings.TrimSpace(s)) }
func isNone(s string) bool     { n := norm(s); return n == "none" || n == "" }

func ratio(num, denom int) float64 {
	if denom == 0 {
		return 0
	}
	return float64(num) / float64(denom)
}
