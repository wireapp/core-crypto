use crate::{CryptoKeystoreError, Transaction};

impl Transaction {
    /// Do an operation within the context of a savepoint, with a custom check if the outcome indicates the savepoint
    /// should commit.
    ///
    /// See [`Self::with_savepoint`].
    ///
    /// The only difference here is the `outcome_check`: this function is used to determine
    /// whether or not the savepoint should be committed or rolled back. If it returns `true`,
    /// the savepoint is committed. If `false`, it is rolled back.
    pub async fn with_savepoint_with_outcome_check<T, E>(
        &self,
        savepoint_name: &str,
        operation: impl AsyncFnOnce() -> Result<T, E>,
        map_err: impl Fn(&'static str) -> Box<dyn FnOnce(CryptoKeystoreError) -> E>,
        outcome_check: impl FnOnce(&Result<T, E>) -> bool,
    ) -> Result<T, E> {
        self.begin_savepoint(savepoint_name, &map_err)?;
        let outcome = operation().await;
        self.end_savepoint(savepoint_name, outcome_check(&outcome), &map_err)?;
        outcome
    }

    /// Do an operation which has to wait for something other than the database within the context of a savepoint.
    ///
    /// See [`Self::with_savepoint`]. Prefer that one: while this operation waits, whatever else is done on this
    /// transaction becomes part of the savepoint, too.
    pub async fn with_async_savepoint<T, E>(
        &self,
        savepoint_name: &str,
        operation: impl AsyncFnOnce() -> Result<T, E>,
        map_err: impl Fn(&'static str) -> Box<dyn FnOnce(CryptoKeystoreError) -> E>,
    ) -> Result<T, E> {
        self.begin_savepoint(savepoint_name, &map_err)?;
        let outcome = operation().await;
        self.end_savepoint(savepoint_name, outcome.is_ok(), &map_err)?;
        outcome
    }

    // note that in these functions we don't bother caching the sql statements; they're kind of
    // ad-hoc given the variable savepoint name, so we'd expect mostly cache misses anyway

    fn begin_savepoint<E>(
        &self,
        savepoint_name: &str,
        map_err: impl Fn(&'static str) -> Box<dyn FnOnce(CryptoKeystoreError) -> E>,
    ) -> Result<(), E> {
        let conn = self
            .conn()
            .map_err(map_err("getting sql connection to create savepoint"))?;
        let mut stmt = conn
            .prepare(&format!("SAVEPOINT {savepoint_name}"))
            .map_err(Into::into)
            .map_err(map_err("preparing statement to create savepoint"))?;
        stmt.execute([])
            .map_err(Into::into)
            .map_err(map_err("creating savepoint"))?;
        Ok(())
    }

    /// Commit the savepoint if `keep` is set, otherwise roll it back.
    fn end_savepoint<E>(
        &self,
        savepoint_name: &str,
        keep: bool,
        map_err: impl Fn(&'static str) -> Box<dyn FnOnce(CryptoKeystoreError) -> E>,
    ) -> Result<(), E> {
        let conn = self
            .conn()
            .map_err(map_err("getting sql connection to finalize savepoint"))?;

        if keep {
            let mut stmt = conn
                .prepare(&format!("RELEASE SAVEPOINT {savepoint_name}"))
                .map_err(Into::into)
                .map_err(map_err("creating savepoint release stmt"))?;
            stmt.execute([])
                .map_err(Into::into)
                .map_err(map_err("releasing savepoint"))?;
        } else {
            let mut stmt = conn
                .prepare(&format!("ROLLBACK TO SAVEPOINT {savepoint_name}"))
                .map_err(Into::into)
                .map_err(map_err("creating savepoint rollback stmt"))?;
            stmt.execute([])
                .map_err(Into::into)
                .map_err(map_err("rolling back savepoint"))?;
            // after rolling back, releasing the savepoint frees the name, which is not semantically necessary
            // but keeps the amount of savepoint data in memory small
            let mut stmt = conn
                .prepare(&format!("RELEASE SAVEPOINT {savepoint_name}"))
                .map_err(Into::into)
                .map_err(map_err("creating savepoint release stmt after rollback"))?;
            stmt.execute([])
                .map_err(Into::into)
                .map_err(map_err("releasing savepoint after rollback"))?;
        }

        Ok(())
    }

    /// Do an operation within the context of a savepoint.
    ///
    /// <https://sqlite.org/lang_savepoint.html>
    ///
    /// A savepoint is like a transaction, but has a name and can be nested.
    /// This allows for more fine-grained control over what makes it into the history,
    /// or not.
    ///
    /// The operation produces an arbitrary result which is forwarded unmodified to the
    /// output of this method. If that result is ok, the savepoint is released (i.e. committed).
    /// If that result is an error, the savepoint is rolled back.
    ///
    /// Error-mapping is the most complicated part of this. When an error is produced in the course
    /// of this method, we run the `map_err` function with a static context string describing what was
    /// happening. That function must return a second function which transforms a [`CryptoKeystoreError`]
    /// into an instance of `E`.
    ///
    /// This is like [`Self::with_savepoint_with_outcome_check`], but it uses a default outcome check: `Result::is_ok`.
    pub async fn with_savepoint<T, E>(
        &self,
        savepoint_name: &str,
        operation: impl AsyncFnOnce() -> Result<T, E>,
        map_err: impl Fn(&'static str) -> Box<dyn FnOnce(CryptoKeystoreError) -> E>,
    ) -> Result<T, E> {
        self.with_savepoint_with_outcome_check(savepoint_name, operation, map_err, Result::is_ok)
            .await
    }
}
