package policy

// Layer orders policy sources; a higher value takes precedence.
type Layer int

const (
	LayerBuiltIn Layer = iota + 1
	LayerGlobal
	LayerRepoFile
	LayerProjectEntry
)

var layerNames = map[Layer]string{
	LayerBuiltIn:      "built-in",
	LayerGlobal:       "global policy",
	LayerRepoFile:     "repo file (trusted)",
	LayerProjectEntry: "global projects entry",
}

// isProject reports whether the layer reads a ProjectLayer instead of a File.
func (l Layer) isProject() bool {
	return l == LayerRepoFile || l == LayerProjectEntry
}

const unknownLayerName = "unknown layer"

func (l Layer) String() string {
	if name, ok := layerNames[l]; ok {
		return name
	}
	return unknownLayerName
}
