/*
  SmartPGP : JavaCard implementation of OpenPGP card v3 specification
  https://github.com/ANSSI-FR/SmartPGP

  This program is free software; you can redistribute it and/or
  modify it under the terms of the GNU General Public License
  as published by the Free Software Foundation; either version 2
  of the License, or (at your option) any later version.

  This program is distributed in the hope that it will be useful,
  but WITHOUT ANY WARRANTY; without even the implied warranty of
  MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
  GNU General Public License for more details.

  You should have received a copy of the GNU General Public License
  along with this program; if not, write to the Free Software
  Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.
*/

package fr.anssi.smartpgp;

import org.globalplatform.upgrade.Element;
import org.globalplatform.upgrade.UpgradeManager;

final class FingerprintElement {

    static Element save(final Fingerprint fingerprint) {
        return UpgradeManager.createElement(Element.TYPE_SIMPLE, (short)0, (short)1)
            .write(fingerprint.data);
    }

    static Fingerprint restore(final Element element) {
        element.initRead();
        return new Fingerprint((byte[])element.readObject());
    }
}
