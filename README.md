# NextBox-core

The proxy core of [NextBox](https://github.com/Efah-Dev/NextBox).

NextBox-core is a modified version of [sing-box](https://github.com/SagerNet/sing-box),
the universal proxy platform by nekohasekai and the sing-box contributors. Its source
was imported from sing-box v1.15.0-beta.1 and is changed only for what NextBox needs.

NextBox-core is not sing-box. It is not affiliated with, endorsed by or supported by
the sing-box project: please do not report problems with it there.

## Changes from sing-box

- What acts on GitHub by itself (workflows, issue templates, the funding file, the
  dependency bot's settings) is removed: it belongs to the sing-box project.

- The program reports itself as NextBox-core, with its own version (`nextbox/VERSION`)
  and the version of the sing-box source it is based on.
- VLESS outbound: `encryption`, the VLESS encryption of Xray-core
  (`mlkem768x25519plus…`). The code in `common/vlessenc` is taken from Xray-core
  and stays under the Mozilla Public License 2.0 (`common/vlessenc/LICENSE`).

Later changes are added to this list as they are made.

## Documentation

The configuration is sing-box's: https://sing-box.sagernet.org

## License

NextBox-core is distributed under the same terms as sing-box. The notice of
sing-box's author follows, unchanged:

```
Copyright (C) 2022 by nekohasekai <contact-sagernet@sekai.icu>

This program is free software: you can redistribute it and/or modify
it under the terms of the GNU General Public License as published by
the Free Software Foundation, either version 3 of the License, or
(at your option) any later version.

This program is distributed in the hope that it will be useful,
but WITHOUT ANY WARRANTY; without even the implied warranty of
MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with this program. If not, see <http://www.gnu.org/licenses/>.

In addition, no derivative work may use the name or imply association
with this application without prior consent.
```

The full text of the GNU General Public License is in [LICENSE](LICENSE). The
changes made for NextBox are under the same license.
