-- The ReInit proposal a group committed to, kept while the group is suspended until the successor group exists.
CREATE TABLE reinit_proposals (
  conversation_id BLOB NOT NULL PRIMARY KEY,
  proposal BLOB NOT NULL,
  FOREIGN KEY (conversation_id) REFERENCES mls_groups (id) ON DELETE CASCADE
);
