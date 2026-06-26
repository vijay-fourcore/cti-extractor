package ingest

import "github.com/vijay-fourcore/cti-extractor/pkg/ingest/content"

type Document = content.Document
type Section = content.Section
type Image = content.Image
type Table = content.Table
type Block = content.Block
type BlockType = content.BlockType
type CodeBlock = content.CodeBlock

const (
	BlockParagraph  = content.BlockParagraph
	BlockList       = content.BlockList
	BlockCode       = content.BlockCode
	BlockBlockquote = content.BlockBlockquote
	BlockTable      = content.BlockTable
	BlockImage      = content.BlockImage
)
