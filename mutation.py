import itertools
from typing import List, Optional


LEET_MAP = {"a": "4@", "e": "3", "i": "1!", "o": "0", "s": "5$", "t": "7", "b": "8", "g": "9"}


def _leet_variants(word: str) -> List[str]:
    positions = [(i, LEET_MAP[c]) for i, c in enumerate(word.lower()) if c in LEET_MAP]
    if not positions:
        return [word]
    results = [word]
    for i, replacements in positions:
        new_results = []
        for r in results:
            new_results.append(r)
            for ch in replacements:
                chars = list(r)
                chars[i] = ch
                new_results.append("".join(chars))
            if len(new_results) > 200:
                break
        results = new_results
        if len(results) > 200:
            break
    return results[:200]


def _capitalize_variants(word: str) -> List[str]:
    return [word, word.capitalize(), word.upper(), word.lower(),
            word[0].upper() + word[1:] if len(word) > 1 else word.upper()]


def mutate_passwords(
    base_words: List[str],
    company: Optional[str] = None,
    years: Optional[List[int]] = None,
    leet: bool = True,
    special: bool = True,
    capitalize: bool = True,
    max_variants_per_word: int = 50,
) -> List[str]:
    if years is None:
        import datetime
        current_year = datetime.datetime.now().year
        years = list(range(current_year - 3, current_year + 1))

    special_chars = ["!", "@", "#", "$", "%", "&", "*", "?"]
    suffixes = [str(y) for y in years] + (special_chars if special else [])
    prefixes = [company, company.lower(), company.upper(), company[:3], company[:4]] if company else []

    seen = set()
    results = []

    for word in base_words:
        word = word.strip()
        if not word or word in seen:
            continue
        variants = [word]

        if capitalize:
            variants.extend(_capitalize_variants(word))
        if leet:
            variants.extend(_leet_variants(word))

        for v in variants:
            if len(results) >= max_variants_per_word * len(base_words):
                break

            results.append(v)
            seen.add(v)

            for sfx in suffixes:
                v2 = f"{v}{sfx}"
                if v2 not in seen:
                    seen.add(v2)
                    results.append(v2)
                v3 = f"{v}_{sfx}"
                if v3 not in seen:
                    seen.add(v3)
                    results.append(v3)

            for pfx in prefixes:
                v4 = f"{pfx}{v}"
                if v4 not in seen:
                    seen.add(v4)
                    results.append(v4)

            if special:
                for sc in special_chars[:3]:
                    for sfx in [str(y) for y in years[:2]]:
                        v5 = f"{v}{sfx}{sc}"
                        if v5 not in seen:
                            seen.add(v5)
                            results.append(v5)
                        v6 = f"{v}{sc}{sfx}"
                        if v6 not in seen:
                            seen.add(v6)
                            results.append(v6)

            if len(results) >= max_variants_per_word * len(base_words):
                break

    return results
