package mooring

type Booking struct {
	Reserved int `json:"reserved" db:"reserved_units"`
}

type Decision struct {
	Free      int    `json:"free"`
	ErrorText string `json:"error,omitempty"`
}

// CapacityError implements the standard error contract even after an L3 export.
type CapacityError struct{}

func (CapacityError) Error() string { return "outside capacity" }
