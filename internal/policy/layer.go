package policy

// Layer orders policy sources; a higher value takes precedence.
type Layer int

const (
	LayerBuiltIn Layer = iota + 1
	LayerGlobal
)

var layerNames = map[Layer]string{
	LayerBuiltIn: "built-in",
	LayerGlobal:  "global policy",
}

const unknownLayerName = "unknown layer"

func (l Layer) String() string {
	if name, ok := layerNames[l]; ok {
		return name
	}
	return unknownLayerName
}
