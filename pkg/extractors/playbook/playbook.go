package playbook

type Motivation string
type TransfersAccess string

const (
	MotivationEspionage     Motivation = "espionage"
	MotivationFinancialGain Motivation = "financial_gain"
	MotivationBoth          Motivation = "both"
	MotivationNone          Motivation = "None"
)

const (
	TransfersAccessTrue  TransfersAccess = "true"
	TransfersAccessFalse TransfersAccess = "false"
	TransfersAccessNone  TransfersAccess = "None"
)

type TTP struct {
	TacticID         string `json:"tactic_id"`
	TacticName       string `json:"tactic_name"`
	TechniqueID      string `json:"technique_id"`
	TechniqueName    string `json:"technique_name"`
	SubtechniqueID   string `json:"subtechnique_id"`
	SubtechniqueName string `json:"subtechnique_name"`
	Procedure        string `json:"procedure"`
}

type Step struct {
	ID                 string   `json:"id"`
	NextStepID         string   `json:"next_step_id"`
	TTP                TTP      `json:"ttp"`
	InfrastructureRefs []string `json:"infrastructure_refs"`
	HashRefs           []string `json:"hash_refs"`
	Evidence           string   `json:"evidence"`
	Confidence         string   `json:"confidence"`
}

type Playbook struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Description string `json:"description"`
	Steps       []Step `json:"steps"`
	Evidence    string `json:"evidence"`
	Confidence  string `json:"confidence"`
}

type ThreatActor struct {
	ID              string          `json:"id"`
	Name            string          `json:"name"`
	Aliases         []string        `json:"aliases"`
	Country         string          `json:"country"`
	Motivation      Motivation      `json:"motivation"`
	TransfersAccess TransfersAccess `json:"transfers_access"`
	Playbooks       []Playbook      `json:"playbooks"`
	Evidence        string          `json:"evidence"`
	Confidence      string          `json:"confidence"`
}
