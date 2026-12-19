package execenv

import (
	"testing"

	gormsqlite "gorm.io/driver/sqlite"
	"gorm.io/gorm"
	_ "modernc.org/sqlite"
)

func TestExecutionConfigValidationAndPersistence(t *testing.T) {
	db, err := gorm.Open(gormsqlite.New(gormsqlite.Config{DriverName: "sqlite", DSN: ":memory:"}), &gorm.Config{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AutoMigrate(&ExecutionConfig{}); err != nil {
		t.Fatal(err)
	}

	config, err := LoadExecutionConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID != nil {
		t.Fatalf("default execution UID = %v, want unset", *config.ExecutionUID)
	}

	zero := uint32(0)
	if err := SaveExecutionConfig(db, ExecutionConfig{ExecutionUID: &zero}); err == nil {
		t.Fatal("saving UID 0 succeeded, want validation error")
	}
	uid := uint32(65532)
	if err := SaveExecutionConfig(db, ExecutionConfig{ExecutionUID: &uid}); err != nil {
		t.Fatalf("save non-root UID: %v", err)
	}
	config, err = LoadExecutionConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID == nil || *config.ExecutionUID != uid {
		t.Fatalf("loaded UID = %v, want %d", config.ExecutionUID, uid)
	}
	if err := SaveExecutionConfig(db, ExecutionConfig{}); err != nil {
		t.Fatalf("clear execution UID: %v", err)
	}
	config, err = LoadExecutionConfig(db)
	if err != nil {
		t.Fatal(err)
	}
	if config.ExecutionUID != nil {
		t.Fatalf("cleared execution UID = %v, want unset", *config.ExecutionUID)
	}
}
