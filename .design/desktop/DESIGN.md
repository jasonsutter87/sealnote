# Design system (existing sealnote look; variants change layout, not brand)

## Tokens (from public/app.css)
| name | value | role |
|---|---|---|
| bg | #0f131b | page |
| card | #171d29 | panels |
| line | #2a3345 | borders, hairlines |
| ink | #e7eaf0 | text |
| muted | #95a0b4 | secondary text |
| gold | #e8b04a | primary action, focus |
| wax | #c2412d | the seal mark only (and the destructive tint) |
| ok | #4fb286 | opened / plaintext border |

**Type.** system-ui for interface text, the platform mono for anything secret (note, password, link, ciphertext). No web fonts: the CSP is `'self'` only and a secrets page shouldn't call out to a font CDN. Scale: 13 / 14 / 16 / 20 / 28 / 40.

**Rules.**
- Wax red is the seal and nothing else. Gold is the single action color.
- Secrets are always mono. Ciphertext is dim mono; plaintext is bright mono with a green edge.
- One motion moment per variant, answering an action (sealing or opening). Reduced motion: none.

## Variants

### workbench: a two-pane desk
- **Bet:** a sender's real task is editing a file, so give the secret a proper editor (line numbers, keys highlighted, a key count) and put every setting in a sticky side panel. Same split for every screen: content left, actions right.
- **Graft:** big app-window framing (from *linear*), redrawn in sealnote tokens.
- **Layout:**
```
[ brand ...................................... ]
[ editor (2fr)              | side panel (1fr) ]
[ 1 DATABASE_URL=…          | Password          ]
[ 2 STRIPE_SECRET_KEY=…     | Expires  Destroy  ]
[                           | [ Seal it ]       ]
```
- **Memorable:** the editor turns to ciphertext in place when you seal, with the wax seal stamped on its corner.

### envelope: the object on a desk
- **Bet:** the client isn't technical, so make the safety visible as a physical thing: a letter that gets folded into an envelope with a wax seal. Desktop gives room to show the object big, with the controls beside it.
- **Graft:** a single hero object on a plinth (from *vercel*), but warm, using the wax seal.
- **Layout:**
```
[        letter sheet (object)        | controls  ]
[  ┌─────────────────────────┐        | password  ]
[  │ KEY=value …             │        | expiry    ]
[  └─────────────────────────┘        | ( seal )  ]
```
- **Memorable:** the primary button is the wax seal itself, a round red stamp you press.

### two-channels: the safety rule as the layout
- **Bet:** the one thing people get wrong is sending link and password the same way. Make the two channels the structure of the page: on desktop the result is a diagram with two separate lanes that meet at the client.
- **Graft:** hairline-ruled columns and diagram cards (from *render* / *dub*), redrawn dark.
- **Layout:**
```
[ You ]──link (email/Slack)──────────┐
                                     ├──[ Client ]
[ You ]──password (text/call)────────┘
```
- **Memorable:** the two lanes, each with its own Copy button and "send it by" hint, drawn as real paths.

**Sameness check:** workbench leads with the editor, envelope leads with an object, two-channels leads with a diagram. Three different first screens.
