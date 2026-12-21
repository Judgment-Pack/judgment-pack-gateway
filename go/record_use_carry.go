package main

// A store rotation carries the record takes (ADR-0085): a take is never
// forgotten by a new store, so a record taken before the rotation stays
// taken after it.

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// carryRecordTakes copies every take of the old store into the new one at
// a store rotation, so a rotation opens no record again (ADR-0085). Each is
// written whole and exclusively, as a take is; one there already, as a
// rotation stopped by a crash leaves it, is held to the same bytes. A take
// of the old store that does not read refuses the rotation: it is a record
// that would be open again in the new store.
func carryRecordTakes(oldStore, newStore string) error {
	refused := func(why string, err error) error {
		return fmt.Errorf("the takes of single-use records: %s: %v; the store is not rotated", why, err)
	}
	old, err := os.OpenRoot(oldStore)
	if err != nil {
		return refused("the old store cannot be held", err)
	}
	defer old.Close()
	actions, err := openActionDirectoryIfThere(old, "actions")
	if err != nil || actions == nil {
		if err != nil {
			return refused("the old store's action journal does not read", err)
		}
		return nil
	}
	defer actions.Close()
	used, err := openActionDirectoryIfThere(actions, recordUseDirectory)
	if err != nil || used == nil {
		if err != nil {
			return refused("the old store's takes do not read", err)
		}
		return nil
	}
	defer used.Close()
	entries, err := listHeld(used)
	if err != nil {
		return refused("the old store's takes cannot be listed", err)
	}
	var takes []actionRecord
	for _, e := range entries {
		if isStaging(e) {
			continue
		}
		if !isLowerHexOfLen(e.Name(), 64) {
			return refused("the old store's takes hold "+requestText(e.Name()), errors.New("not a take"))
		}
		raw, err := readActionRecord(used, e.Name(), recordUseLimit)
		if err != nil {
			return refused("the take "+e.Name()+" does not read", err)
		}
		takes = append(takes, actionRecord{e.Name(), raw, recordUseLimit})
	}
	if len(takes) == 0 {
		return nil
	}
	at, err := filepath.Abs(newStore)
	if err != nil {
		return refused("the new store's path does not resolve", err)
	}
	journal, err := openActionJournal(at)
	if err != nil {
		return refused("the new store's action journal cannot be made", err)
	}
	defer journal.close()
	there, err := openActionChild(journal.root, recordUseDirectory)
	if err != nil {
		return refused("the new store's takes cannot be made", err)
	}
	defer there.Close()
	for _, take := range takes {
		err := publishActionRecord(there, take)
		if errors.Is(err, errActionRecordExists) {
			raw, readErr := readActionRecord(there, take.name, recordUseLimit)
			if readErr != nil || !bytes.Equal(raw, take.raw) {
				return refused("the new store holds the take "+take.name+" with other bytes", readErr)
			}
			continue
		}
		if err != nil {
			return refused("the take "+take.name+" could not be carried", err)
		}
	}
	return nil
}

// newRecordTakesFree is whether a new store's action journal holds nothing
// but takes a rotation stopped by a crash carried: its takes' directory,
// with takes and staging directories in it.
func newRecordTakesFree(dir string) bool {
	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 || entries[0].Name() != recordUseDirectory || !entries[0].IsDir() {
		return false
	}
	takes, err := os.ReadDir(filepath.Join(dir, recordUseDirectory))
	if err != nil {
		return false
	}
	for _, e := range takes {
		if !isStaging(e) && (!e.Type().IsRegular() || !isLowerHexOfLen(e.Name(), 64)) {
			return false
		}
	}
	return true
}
