package content

type BlockType string

const (
	BlockParagraph  BlockType = "paragraph"
	BlockList       BlockType = "list"
	BlockCode       BlockType = "code"
	BlockBlockquote BlockType = "blockquote"
	BlockTable      BlockType = "table"
	BlockImage      BlockType = "image"
)

type Document struct {
	SourceURL       string
	Title           string
	Metadata        map[string]string
	Sections        []Section
	Images          []Image
	Tables          []Table
	Links           []string
	PreservedBlocks []CodeBlock
	Markdown        string
}

type Section struct {
	Heading string
	Level   int
	Blocks  []Block
}

type Block struct {
	Type       BlockType
	Text       string
	Items      []string
	Ordered    bool
	Code       *CodeBlock
	TableIndex int
	ImageIndex int
}

type CodeBlock struct {
	Language string
	Text     string
	Context  string
}

type Image struct {
	URL             string
	Alt             string
	Title           string
	Caption         string
	SurroundingText string
	SectionHeading  string
	Relevant        bool
	RelevanceReason string
	Enrichment      string
}

type Table struct {
	Caption string
	Headers []string
	Rows    [][]string
}
