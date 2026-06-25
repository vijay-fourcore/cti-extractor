package executable

type ExecutionForm string
type Injection string
type IsMasquerading string
type Role string
type C2Behavior string

const (
	ExecutionFormFilebased ExecutionForm = "filebased"
	ExecutionFormFileless  ExecutionForm = "fileless"
	ExecutionFormNone      ExecutionForm = "None"
)

const (
	InjectionTrue  Injection = "true"
	InjectionFalse Injection = "false"
	InjectionNone  Injection = "None"
)

const (
	IsMasqueradingTrue  IsMasquerading = "true"
	IsMasqueradingFalse IsMasquerading = "false"
	IsMasqueradingNone  IsMasquerading = "None"
)

const (
	RoleComponent Role = "component"
	RoleOutput    Role = "output"
	RoleNone      Role = "None"
)

const (
	C2BehaviorActive  C2Behavior = "active"
	C2BehaviorPassive C2Behavior = "passive"
	C2BehaviorNone    C2Behavior = "None"
)

type File struct {
	Filepath       string         `json:"filepath"`
	IsMasquerading IsMasquerading `json:"is_masquerading"`
	Role           Role           `json:"role"`
}

type C2 struct {
	DomainOrIP string     `json:"domain_or_IP"`
	C2Behavior C2Behavior `json:"c2_behavior"`
}

type Hash struct {
	Hash              string        `json:"hash"`
	ExecutionForm     ExecutionForm `json:"execution_form"`
	Filepath          string        `json:"filepath"`
	Injection         Injection     `json:"injection"`
	InjectedProcesses []string      `json:"injected_processes"`
	Cmdline           string        `json:"cmdline"`
	Files             []File        `json:"files"`
	C2s               []C2          `json:"c2s"`
	Evidence          string        `json:"evidence"`
	Confidence        string        `json:"confidence"`
}
