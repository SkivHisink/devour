# Zapret for Devour

English · [Русский](README.ru.md)

Choose a local Zapret profile automatically, switch profiles or edit them in
**Settings → Mods**.
The Zapret mod requires a Windows build of Devour with schema 2 mod support.

1. Install the mod by pasting the URL of its public GitHub repository into
   **Settings → Mods**.
2. On the **Zapret** card, choose the root of your extracted Flowseal bundle
   containing `bin/winws.exe` and the `general*.bat` profiles.
3. Select a profile, then choose **Start Zapret**. Windows may ask for
   permission to start the local executable.
4. While Zapret is running, choose another profile and apply it in the card.
   Devour restarts its Zapret process with the selected profile. The card shows
   the active profile separately from the selection.

## Find a stable profile

1. If Devour is already running without administrator rights, choose
   **Settings → Quit Devour** or **Quit** from the Devour tray menu. Closing
   the window hides it while the tray icon is active. Then start Devour with
   **Run as administrator** so Windows can start each Zapret profile without
   asking again.
2. In the **Zapret** card, choose **Configure check** and save the HTTPS address
   of the site you want to reach. Use an address that returns a direct HTTP 2xx
   response to a HEAD request.
3. Choose **Find stable profile**. Devour runs the available bundle profiles
   and your custom profiles one at a time. It makes three separate HTTPS HEAD
   requests per profile and shows the progress in the card.

Devour counts HTTP 2xx responses. A profile needs at least two successes out of
three to qualify. The highest success count wins. If several profiles tie,
Devour prefers the previously active profile or, if Zapret was stopped, the
saved profile. If the tie remains, the first of the tied profiles in the list
wins. Devour applies the winner and saves it for the next start.

If you cancel or no profile qualifies, Devour returns to the previous running
profile if it can. If Zapret was stopped before the search, it stays stopped.

## Automatic connection check

While Zapret is running, Devour checks the configured address in batches of
three requests. The first batch follows a successful start or profile change.
Later batches run about once a minute and report the result for the active
profile. The result describes access to that address through the current
connection. Clear the address to turn off the checks.

## Custom profiles

Create a profile in the Zapret card. The editor pre-fills the arguments of the
selected profile when one is selected. Give the profile a name and edit or
replace its supported `winws` arguments. Save selects the custom profile.
Apply it when ready.
Devour saves custom profiles in its own local settings and keeps the original
Flowseal profiles intact.

Devour reads the arguments of the selected profile and starts the
`winws.exe` in the folder you chose. Zapret applies at the Windows network
level. This integration is for Flowseal bundles that use `winws.exe`.
Bundles using `winws2.exe` have a different profile format and require separate support.

[Flowseal bundle](https://github.com/Flowseal/zapret-discord-youtube)
