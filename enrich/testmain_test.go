package enrich

import (
	"os"
	"testing"

	"github.com/elb1982az-del/Altex-al/db"
)

func TestMain(m *testing.M) {
	db.SuffixTestDatabase("enrich")
	os.Exit(m.Run())
}
