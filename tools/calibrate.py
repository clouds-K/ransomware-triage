"""Ligne de commande du banc d'essai (outil de développement).

Exemple :
    python tools\\calibrate.py DOSSIER --seed 1234 --json rapport.json

Les fichiers d'origine ne sont jamais modifiés. Le rapport ne contient aucun
nom de fichier. Ne pas enregistrer le rapport JSON dans le dépôt.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from triage.calibration import (
    DEFAULT_SEED,
    format_report,
    report_to_dict,
    run_calibration,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Banc d'essai du moteur de triage.")
    parser.add_argument("folder", type=Path, help="dossier de fichiers sains")
    parser.add_argument(
        "--seed", type=int, default=DEFAULT_SEED, help="graine du hasard"
    )
    parser.add_argument(
        "--json", type=Path, dest="json_path", help="écrire un rapport JSON"
    )
    args = parser.parse_args()

    if not args.folder.is_dir():
        print("Dossier introuvable.")
        return 1

    report = run_calibration(args.folder, seed=args.seed)
    print(format_report(report))
    if args.json_path is not None:
        args.json_path.write_text(
            json.dumps(report_to_dict(report), indent=2, sort_keys=True),
            encoding="utf-8",
        )
        print(f"\nRapport JSON écrit : {args.json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
