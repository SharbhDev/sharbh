section: Fixed

* The mobile editor `FindStep` now clamps the active match index after an edit shrinks the match list, so `active_index` stays within `1..=total_matches` and the viewport follows the match.
