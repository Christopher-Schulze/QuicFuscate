use dioxus::prelude::*;

/// An entry of a list that may already be gone and only fades out.
#[derive(Clone, PartialEq)]
pub struct Present<Item> {
    pub item: Item,
    pub is_leaving: bool,
}

/// Keeps removed entries of a list until their last animation has ended.
pub struct Presence<Item: 'static> {
    shown: CopyValue<Vec<Present<Item>>>,
    changes: Signal<usize>,
    key: fn(&Item) -> &str,
}

impl<Item> Clone for Presence<Item> {
    fn clone(&self) -> Self {
        *self
    }
}

impl<Item> Copy for Presence<Item> {}

impl<Item> PartialEq for Presence<Item> {
    fn eq(&self, other: &Self) -> bool {
        self.changes == other.changes
    }
}

pub fn use_presence<Item: Clone + 'static>(key: fn(&Item) -> &str) -> Presence<Item> {
    let shown = use_hook(|| CopyValue::new(Vec::new()));
    let changes = use_signal(|| 0);
    Presence { shown, changes, key }
}

impl<Item: Clone + 'static> Presence<Item> {
    /// The entries to draw: the present ones in their order, and between them those that are leaving.
    pub fn update(&mut self, items: impl IntoIterator<Item = Item>) -> Vec<Present<Item>> {
        let _ = (self.changes)();
        let merged = merge(&self.shown.read(), items, self.key);
        self.shown.set(merged.clone());
        merged
    }

    /// Call this when the last animation of an entry has ended.
    pub fn remove(&mut self, key: &str) {
        self.shown.write().retain(|each| !(each.is_leaving && (self.key)(&each.item) == key));
        *self.changes.write() += 1;
    }
}

fn merge<Item: Clone>(
    before: &[Present<Item>],
    items: impl IntoIterator<Item = Item>,
    key: fn(&Item) -> &str,
) -> Vec<Present<Item>> {
    let mut merged: Vec<_> =
        items.into_iter().map(|item| Present { item, is_leaving: false }).collect();
    for (index, old) in before.iter().enumerate() {
        if merged.iter().any(|each| key(&each.item) == key(&old.item)) {
            continue;
        }
        // Behind the nearest neighbor above that is still there.
        let neighbor = before[..index]
            .iter()
            .rev()
            .find_map(|above| merged.iter().position(|each| key(&each.item) == key(&above.item)));
        merged.insert(
            neighbor.map_or(0, |at| at + 1),
            Present { item: old.item.clone(), is_leaving: true },
        );
    }
    merged
}

#[cfg(test)]
mod tests {
    use super::*;

    fn step(before: &[Present<String>], items: &[&str]) -> Vec<Present<String>> {
        merge(before, items.iter().map(|item| (*item).to_owned()), |item| item)
    }

    fn text(list: &[Present<String>]) -> String {
        list.iter()
            .map(|each| format!("{}{}", each.item, if each.is_leaving { "-" } else { "" }))
            .collect::<Vec<_>>()
            .join(" ")
    }

    #[test]
    fn a_removed_entry_keeps_its_place_while_it_leaves() {
        let start = step(&[], &["a", "b", "c", "d"]);
        let next = step(&start, &["a", "d", "e"]);
        assert_eq!(text(&next), "a b- c- d e");
        assert_eq!(text(&step(&next, &["b", "e"])), "a- b c- d- e");
        assert_eq!(text(&step(&start, &[])), "a- b- c- d-");
    }
}
