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

import javacard.security.KeyPair;
import org.globalplatform.upgrade.Element;
import org.globalplatform.upgrade.UpgradeManager;

final class PGPKeyElement {

    private static final short PRIMITIVES_SIZE =
        Element.SIZE_SHORT + Element.SIZE_BYTE + Element.SIZE_BOOLEAN;
    private static final short OBJECTS_COUNT = 5;

    static Element save(final PGPKey key) {
        return UpgradeManager.createElement(Element.TYPE_SIMPLE, PRIMITIVES_SIZE, OBJECTS_COUNT)
            .write(key.certificate_length)
            .write(key.attributes_length)
            .write(key.has_been_generated)
            .write(FingerprintElement.save(key.fingerprint))
            .write(key.generation_date)
            .write(key.certificate)
            .write(key.attributes)
            .write(key.keys);
    }

    static PGPKey restore(final Element element) {
        element.initRead();
        final PGPKey key = new PGPKey(FingerprintElement.restore((Element)element.readObject()),
                                      (byte[])element.readObject(),
                                      (byte[])element.readObject(),
                                      (byte[])element.readObject());
        key.keys = (KeyPair)element.readObject();
        key.certificate_length = element.readShort();
        key.attributes_length = element.readByte();
        key.has_been_generated = element.readBoolean();
        return key;
    }
}
