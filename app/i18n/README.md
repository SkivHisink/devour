# Interface languages

The application bundles `ru`, `en`, `de`, `fr`, `hi`, `zh` (Simplified Chinese),
and `es`. English source text is also retained in an explicit English catalog.
Language selection uses the existing `app/language` preference; an empty value
follows the first OS display language, with Russian as the unsupported-language
fallback. Selection changes only the application locale, not the OS settings.

`*.ts` files are editable catalogs; `*.qm` files are compiled Qt resources and
must be regenerated with the pinned Qt 6.11 `lrelease` after changing a catalog.
Do not use `-removeidentical`: English identity entries are intentionally kept.
The application and isolated language tests embed the same seven files.

The existing catalogs include manually maintained `Country` entries used by
`ApplicationController::countryName()`, `City` entries used by `CityNames.h`,
and compatibility C++ contexts.
Do not discard these entries during `lupdate`. Extract app/qml/src into a
temporary inventory and merge new context/source/comment keys instead.

Validate all catalogs without network access using the standard-library script:

```text
python tests/scripts/test_translations.py --lupdate <Qt-6.11-bin>/lupdate.exe --lrelease <Qt-6.11-bin>/lrelease.exe -v
```

It checks current-source coverage, country coverage, locale inventories,
placeholders, markup, completed translations, and exact QM freshness. Use
`--temp-dir` to choose a writable directory inside the checkout. Without the
tool arguments, structural checks still run and tool-dependent checks skip.

Runtime CTest suites: `qml-languages` and `application-languages`. They use
temporary settings and fake controllers/agents; they never start a VPN.
`DEVOUR_LANGUAGE_SCREENSHOT_DIR` optionally saves the seven settings layouts
and language popups, and must point inside the checkout.

Server-authored metadata retains its existing locale contract. Hindi and
Spanish use English metadata. At the presentation boundary, known geographic
city names are localized for entry-city and exit-label fields; signed profile
data, entry identifiers, operator display names, and unknown/custom labels are
not modified. Extend `CityNames.h` and the seven `City` catalogs together.
Some older maintenance/error messages in native controllers are hard-coded
Russian and are outside the current Qt translation inventory.
