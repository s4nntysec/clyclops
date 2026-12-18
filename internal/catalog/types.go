package catalog

// InjectSpec describes one pre-approved simulation inject and the detection
// telemetry expected when it runs. It mirrors the catalog/injects.yaml schema.
type InjectSpec struct {
	ID                     string   `yaml:"id"`
	TechniqueID            string   `yaml:"technique_id"`
	TechniqueName          string   `yaml:"technique_name"`
	Tactic                 string   `yaml:"tactic"`
	Description            string   `yaml:"description"`
	DataSources            []string `yaml:"data_sources"`
	ExpectedEventIDs       []string `yaml:"expected_event_ids"`
	DetectionWindowSeconds int      `yaml:"detection_window_seconds"`
	BlastRadius            string   `yaml:"blast_radius"`
	// Platform is windows, linux or any (default): the host OS the inject targets.
	Platform      string `yaml:"platform,omitempty"`
	Approved      bool   `yaml:"approved"`
	CostEstimate  string `yaml:"cost_estimate"`
	SigmaTemplate string `yaml:"sigma_template"`
	// InjectorContractID is the OpenAEV injector contract executed for this
	// inject (environment-specific; may be set in a local catalog override).
	InjectorContractID string         `yaml:"injector_contract_id,omitempty"`
	Metadata           map[string]any `yaml:"metadata,omitempty"`
	// Source/CreatedBy/ApprovedBy are runtime attributes, never read from YAML.
	Source     string `yaml:"-"`
	CreatedBy  string `yaml:"-"`
	ApprovedBy string `yaml:"-"`
}

type file struct {
	Injects []InjectSpec `yaml:"injects"`
}
