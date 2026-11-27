package web

import (
	"html/template"

	"github.com/Laaaaksh/seatkey/internal/crypto"
	"github.com/Laaaaksh/seatkey/internal/license"
)

var templateFuncs = template.FuncMap{}

func encodedPublicKey(svc *license.Service) string {
	return crypto.EncodePublicKey(svc.PublicKey())
}
