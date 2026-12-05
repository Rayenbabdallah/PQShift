// Package store declares persisted types whose column sizes assume classical keys.
package store

// Device is persisted with GORM.
type Device struct {
	ID        uint
	PublicKey []byte `gorm:"size:65"`
	Thumb     string `gorm:"type:varchar(128)"`
}

// NewDevice records a device key and its hex thumbprint.
func NewDevice(pub []byte, thumb string) *Device {
	return &Device{PublicKey: pub, Thumb: thumb} // sink PQ-IMPACT-COLUMN PQ-IMPACT-COLUMN
}

// Secret holds a wrapped data key.
type Secret struct {
	Wrapped string `gorm:"type:varchar(512)"`
	Note    string `gorm:"type:text"`
}

// User has a signing key stored at its classical size.
type User struct {
	Name   string `validate:"max=64"`
	SigKey []byte `gorm:"size:32"`
}
