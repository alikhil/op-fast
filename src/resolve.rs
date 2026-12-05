use std::collections::HashMap;

use anyhow::Result;

use crate::{
    config::Config,
    delegate::OpDelegate,
    store::{Store, account_key},
};

/// A scoped cache is only valid when the delegate uses the same desktop account.
pub fn resolve(references: &[String], batch: bool) -> Result<HashMap<String, String>> {
    let mut values = HashMap::new();
    if references.is_empty() {
        return Ok(values);
    }
    let config = Config::current()?;
    let token_auth = [
        "OP_SERVICE_ACCOUNT_TOKEN",
        "OP_CONNECT_TOKEN",
        "OP_CONNECT_HOST",
    ]
    .iter()
    .any(|key| std::env::var_os(key).is_some());
    let account = config.account.as_deref().filter(|_| !token_auth);
    let store = account.and_then(|account| match Store::open() {
        Ok(store) => Some((account, store)),
        Err(error) => {
            log::warn!("Cache unavailable: {error}");
            None
        }
    });
    let mut missing = Vec::new();
    for reference in references {
        if let Some((account, store)) = &store
            && !config.resolve_ttl(reference).is_zero()
            && let Some(value) = store.get(&account_key(account, reference))?
        {
            values.insert(reference.clone(), value);
        } else {
            missing.push(reference.as_str());
        }
    }
    if missing.is_empty() {
        return Ok(values);
    }
    let op = OpDelegate::new()?;
    let fetched = if batch {
        op.read_batch(&missing, account)?
    } else {
        let reference = missing[0];
        HashMap::from([(reference.to_owned(), op.read(reference, account)?)])
    };
    for (reference, value) in fetched {
        let ttl = config.resolve_ttl(&reference);
        if let Some((account, store)) = &store
            && !ttl.is_zero()
        {
            store.put(&account_key(account, &reference), &value, ttl)?;
        }
        values.insert(reference, value);
    }
    Ok(values)
}
