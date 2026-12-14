"""Phase 2 STUDENT STARTER: simplified, Bombe-inspired Enigma cryptanalysis.

Uses the historical Enigma I rotor wirings and Phase 1's *simplified* model:
all rings fixed at A, three rotors I/II/III, Reflector B, correct double-stepping.

Important historical distinction: this is a SOFTWARE TEACHING MODEL, not an
accurate electrical/emulation model of a Turing-Welchman Bombe. In particular
its full-stepping rotor core and partial plugboard propagation are pedagogical
choices. A returned stop is a HYPOTHESIS, not a proven complete Enigma key.

Complete TODOs 1-7. This depends on your COMPLETED Phase 1 starter module.

Run public tests:
    python -m unittest -v test_bombe_public_simplified.py

Examples in docstrings describe expected results and may fail until TODOs
have been completed. Python 3.10+; standard library only.
"""
from __future__ import annotations

from collections import Counter
from itertools import permutations, product

from enigma_starter_simplified import (
    ALPHABET, ROTOR_SPECS, REFLECTOR_B,
    Rotor, Reflector, make_machine,
)


def normalize(text: str) -> str:
    """Uppercase and keep ASCII A-Z only.

    >>> normalize('Weather report: 06:30!')
    'WEATHERREPORT'
    """
    if not isinstance(text, str):
        raise ValueError('Expected text')
    return ''.join(c for c in text.upper() if c in ALPHABET)


def crib_alignments(ciphertext: str, crib: str) -> list[int]:
    """Return zero-based crib offsets without a same-letter collision.

    >>> crib_alignments('QAXD', 'AB')
    [0, 2]
    >>> crib_alignments('AXYZ', 'A')
    [1, 2, 3]
    """
    if not isinstance(ciphertext, str) or not isinstance(crib, str):
        raise ValueError('Ciphertext and crib must be text')
    ciphertext = normalize(ciphertext)
    crib = normalize(crib)
    if not crib:
        return []

    alignments = []
    for offset in range(len(ciphertext) - len(crib) + 1):
        if all(crib[j] != ciphertext[offset + j] for j in range(len(crib))):
            alignments.append(offset)
    return alignments


class CribMenu:
    """A crib aligned against intercepted ciphertext, stored as letter edges.

    Each edge is (absolute_message_index, plaintext_letter, ciphertext_letter).
    The graph links plaintext and ciphertext letters, but edge labels preserve
    message position because each position has a DIFFERENT rotor permutation.

    >>> m = CribMenu('QAZB', 'HI', 1)
    >>> m.edges
    ((1, 'H', 'A'), (2, 'I', 'Z'))
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain letters')
        if not isinstance(offset, int) or offset not in crib_alignments(self._ciphertext, self._crib):
            raise ValueError('Offset out of bounds or self-encryption collision')
        self._offset = offset
        self._edges = tuple((offset+j, p, c)
                            for j, (p, c) in enumerate(zip(self._crib, self._ciphertext[offset:offset+len(self._crib)])))

    @property
    def offset(self) -> int:
        return self._offset

    @property
    def edges(self) -> tuple[tuple[int, str, str], ...]:
        return self._edges

    @property
    def crib(self) -> str:
        return self._crib

    def degrees(self) -> dict[str, int]:
        """Count incident edges; a repeated letter may make a useful test letter."""
        counts = Counter()
        for _index, plaintext, ciphertext in self._edges:
            counts[plaintext] += 1
            counts[ciphertext] += 1
        return dict(counts)

    def suggested_test_letter(self) -> str:
        """Choose a frequently occurring letter in the menu (ties alphabetical)."""
        degrees = self.degrees()
        if not degrees:
            raise ValueError('Menu has no edges')
        highest = max(degrees.values())
        return min(letter for letter, degree in degrees.items() if degree == highest)


def _core_tables(order: tuple[str, str, str], positions: str, last_index: int) -> list[tuple[int, ...]]:
    """Compute electrical core permutation for *every* absolute message index.

    No plugboard. Rotor stepping occurs once BEFORE each table is sampled.
    It reuses Phase 1's public Rotor interface, not private machine fields.
    """
    if not isinstance(order, (tuple, list)) or len(order) != 3 or len(set(order)) != 3:
        raise ValueError('Order must specify three distinct rotor names')
    if not isinstance(positions, str) or len(positions) != 3:
        raise ValueError('Starting windows must be three letters')
    if isinstance(last_index, bool) or not isinstance(last_index, int) or last_index < 0:
        raise ValueError('last_index must be a nonnegative integer')

    positions = positions.upper()
    rotors = []
    for name, letter in zip(order, positions):
        if name not in ROTOR_SPECS:
            raise ValueError(f'Unknown rotor: {name}')
        wiring, notch = ROTOR_SPECS[name]
        rotors.append(Rotor(name, wiring, notch, position=letter))
    reflector = Reflector(REFLECTOR_B)
    left, middle, right = rotors

    tables = []
    for _i in range(last_index + 1):
        right_at_notch = right.at_notch
        middle_at_notch = middle.at_notch
        right.advance()
        if right_at_notch or middle_at_notch:
            middle.advance()
        if middle_at_notch:
            left.advance()

        table = []
        for x in range(26):
            signal = right.forward(x)
            signal = middle.forward(signal)
            signal = left.forward(signal)
            signal = reflector.reflect(signal)
            signal = left.backward(signal)
            signal = middle.backward(signal)
            signal = right.backward(signal)
            table.append(signal)
        tables.append(tuple(table))
    return tables


def _assign(mapping: dict[str, str], a: str, b: str) -> bool:
    """Try to extend an involution with a <-> b; raise on contradiction."""
    if mapping.get(a, b) != b or mapping.get(b, a) != a:
        raise ValueError('Contradictory plugboard assignment')
    changed = (a not in mapping or b not in mapping)
    mapping[a] = b
    mapping[b] = a
    return changed


def _pair_count(mapping: dict[str, str]) -> int:
    return sum(a < b for a, b in mapping.items())


class BombeSimulator:
    """Search rotor settings and propagate crib-derived plugboard constraints.

    Core search is exhaustive only when the plugboard is disabled. The
    Bombe-inspired method tests ONE guessed plugboard partner for a letter in
    the menu and propagates deductions; it does NOT search every still-unknown
    plugboard connection. Therefore 'stops' are *partial* hypotheses.
    """
    def __init__(self, ciphertext: str, crib: str):
        self._ciphertext = normalize(ciphertext)
        self._crib = normalize(crib)
        if not self._crib:
            raise ValueError('Crib must contain at least one letter')

    @property
    def ciphertext(self) -> str:
        return self._ciphertext

    @property
    def crib(self) -> str:
        return self._crib

    def alignments(self) -> list[int]:
        return crib_alignments(self._ciphertext, self._crib)

    def menu(self, offset: int) -> CribMenu:
        return CribMenu(self._ciphertext, self._crib, offset)

    def search_no_plugboard(self, orders=None, offsets=None, positions=None) -> list[tuple[tuple[str, str, str], str, int]]:
        """Exhaustive exact search for a DISABLED plugboard.

        Returns ALL matches as (order, initial windows, crib offset), sorted
        in order of exploration. Candidates can be nonunique for short cribs.

        >>> c = make_machine(positions='ABC').process_text('HELLOWORLD')
        >>> ('I', 'II', 'III'), 'ABC', 0  # doctest: +SKIP
        """
        if orders is None:
            order_candidates = list(permutations(('I', 'II', 'III')))
        else:
            order_candidates = [tuple(order) for order in orders]

        if positions is None:
            position_candidates = [''.join(chars) for chars in product(ALPHABET, repeat=3)]
        else:
            position_candidates = list(positions)

        if offsets is None:
            offset_candidates = crib_alignments(self._ciphertext, self._crib)
        else:
            offset_candidates = list(offsets)

        matches = []
        for order in order_candidates:
            for windows in position_candidates:
                machine = make_machine(positions=windows, order=order)
                plaintext = machine.process_text(self._ciphertext)
                for offset in offset_candidates:
                    if offset not in range(len(plaintext) - len(self._crib) + 1):
                        continue
                    if plaintext[offset:offset + len(self._crib)] == self._crib:
                        matches.append((order, windows, offset))
        return matches

    def propagate(self, menu: CribMenu, order: tuple[str, str, str], positions: str,
                  test_letter: str, guessed_partner: str, max_pairs: int = 10) -> dict:
        """Propagate one hypothesis S(test_letter)=guessed_partner across menu edges.

        At index i, S(C_i) = R_i(S(P_i)). A deduced S(x)=y *also* requires
        S(y)=x (reciprocal plugboard). Return partial mapping and checked-edge
        counts; raise ValueError for contradiction or too many pairs.

        An unvisited edge remains UNCHECKED; a success is a *possible* stop,
        not proof that a complete plugboard consistent with the crib exists.
        """
        if not isinstance(test_letter, str) or len(test_letter) != 1:
            raise ValueError('Test letter must be one A-Z letter')
        if not isinstance(guessed_partner, str) or len(guessed_partner) != 1:
            raise ValueError('Guessed partner must be one A-Z letter')
        test_letter = test_letter.upper()
        guessed_partner = guessed_partner.upper()
        if test_letter not in ALPHABET or guessed_partner not in ALPHABET:
            raise ValueError('Plugboard letters must be A-Z')
        if isinstance(max_pairs, bool) or not isinstance(max_pairs, int) or max_pairs < 0:
            raise ValueError('max_pairs must be a nonnegative integer')

        last_index = max((edge[0] for edge in menu.edges), default=menu.offset)
        tables = _core_tables(order, positions, last_index)
        mapping = {}
        _assign(mapping, test_letter, guessed_partner)

        checked = set()
        changed = True
        while changed:
            changed = False
            for edge_number, (index, plaintext, ciphertext) in enumerate(menu.edges):
                applied = False

                if plaintext in mapping:
                    plug_plain = ord(mapping[plaintext]) - 65
                    plug_cipher = tables[index][plug_plain]
                    cipher_letter = ALPHABET[plug_cipher]
                    before = len(mapping)
                    _assign(mapping, ciphertext, cipher_letter)
                    changed = changed or len(mapping) != before
                    applied = True

                if ciphertext in mapping:
                    plug_cipher = ord(mapping[ciphertext]) - 65
                    plug_plain = tables[index][plug_cipher]
                    plain_letter = ALPHABET[plug_plain]
                    before = len(mapping)
                    _assign(mapping, plaintext, plain_letter)
                    changed = changed or len(mapping) != before
                    applied = True

                if applied:
                    checked.add(edge_number)
                if _pair_count(mapping) > max_pairs:
                    raise ValueError('Too many plugboard pairs')

        fixed_letters = tuple(sorted(letter for letter, partner in mapping.items() if letter == partner))
        pairs = tuple(sorted(
            left + right
            for left, right in mapping.items()
            if left < right
        ))
        unresolved = len(menu.edges) - len(checked)
        return {
            'mapping': dict(sorted(mapping.items())),
            'pairs': pairs,
            'fixed_letters': fixed_letters,
            'checked_edges': len(checked),
            'unresolved_edges': unresolved,
        }

    def run_menu(self, menu: CribMenu, order: tuple[str, str, str],
                 positions_to_try, test_letter: str | None = None,
                 partners: str = ALPHABET, max_pairs: int = 10) -> list[dict]:
        """Generate partial Bombe-inspired stops for the supplied rotor candidates.

        Recommended initial exercise: supply 2-5 possible initial windows, NOT
        all 17,576. The optional partner list enables a classroom hypothesis.
        """
        test = menu.suggested_test_letter() if test_letter is None else test_letter
        if not isinstance(test, str) or len(test) != 1:
            raise ValueError('Test letter must be one A-Z letter')
        test = test.upper()
        if test not in ALPHABET:
            raise ValueError('Test letter must be A-Z')

        stops = []
        for positions in positions_to_try:
            for partner in partners:
                try:
                    info = self.propagate(
                        menu, order, positions, test, partner, max_pairs=max_pairs
                    )
                except ValueError:
                    continue
                stops.append({
                    'order': tuple(order),
                    'positions': positions,
                    'test_letter': test,
                    'guessed_partner': partner.upper(),
                    **info,
                })
        return stops


class CandidateChecker:
    """Verify FULL candidate configurations using the completed Phase 1 Enigma.

    A Bombe stop usually has only PARTIAL plugboard wiring; this checker
    requires a full hypothesized set of pairs before a conclusive crib test.
    """
    def __init__(self, ciphertext: str, crib: str, offset: int):
        self.menu = CribMenu(ciphertext, crib, offset)
        self._ciphertext = normalize(ciphertext)

    def check(self, order: tuple[str, str, str], positions: str, pairs=()) -> dict:
        if isinstance(pairs, str):
            raise ValueError('Plugboard pairs must be an iterable of two-letter strings')
        try:
            pair_list = tuple(pairs)
        except TypeError:
            raise ValueError('Plugboard pairs must be an iterable of two-letter strings') from None

        machine = make_machine(positions=positions, pairs=pair_list, order=tuple(order))
        plaintext = machine.process_text(self._ciphertext)
        offset = self.menu.offset
        crib_slice = plaintext[offset:offset + len(self.menu.crib)]
        matches = crib_slice == self.menu.crib

        normalized_pairs = []
        for pair in pair_list:
            pair = pair.upper()
            normalized_pairs.append(''.join(sorted(pair)))
        normalized_pairs.sort()

        return {
            'plaintext': plaintext,
            'matches_crib': matches,
            'crib_slice': crib_slice,
            'positions': positions.upper(),
            'order': tuple(order),
            'pairs': tuple(normalized_pairs),
        }


def main():
    """Run the classroom exercise after completing the TODO methods."""
    ciphertext = 'CLLRHUOGSYSDBJNMEBPBEVSGHYBSB'
    attack = BombeSimulator(ciphertext, 'WETTERVORHERSAGE')
    print('Phase 2 classroom intercept (synthetic data)')
    print('Ciphertext:', ciphertext)
    print('Plausible alignments:', attack.alignments())
    print('Use search_no_plugboard to recover all matching rotor positions.')


if __name__ == '__main__':
    main()
