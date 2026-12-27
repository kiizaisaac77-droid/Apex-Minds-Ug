ALTER TABLE items ADD COLUMN seq INTEGER NOT NULL DEFAULT 0;
CREATE INDEX items_school_seq ON items (school, seq);
CREATE INDEX items_seq ON items (seq);
