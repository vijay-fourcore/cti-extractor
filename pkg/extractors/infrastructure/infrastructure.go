package infrastructure

type IsCompromised string
type AttackStage string
type Usage string

const (
	IsCompromisedTrue  IsCompromised = "true"
	IsCompromisedFalse IsCompromised = "false"
	IsCompromisedNone  IsCompromised = "None"
)

const (
	AttackStageInitialAccess     AttackStage = "initial_access"
	AttackStagePostInitialAccess AttackStage = "post_initial_access"
	AttackStageBoth              AttackStage = "both"
	AttackStageNone              AttackStage = "None"
)

const (
	UsageC2      Usage = "C2"
	UsageHosting Usage = "hosting"
	UsageBoth    Usage = "both"
	UsageNone    Usage = "None"
)

type Infrastructure struct {
	DomainOrIP    string        `json:"domain_or_IP"`
	IsCompromised IsCompromised `json:"is_compromised"`
	AttackStage   AttackStage   `json:"attack_stage"`
	Usage         Usage         `json:"usage"`
	Evidence      string        `json:"evidence"`
	Confidence    string        `json:"confidence"`
}
