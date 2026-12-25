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

import javacard.framework.OwnerPIN;
import javacard.security.AESKey;
import org.globalplatform.upgrade.Element;
import org.globalplatform.upgrade.UpgradeManager;

final class PersistentElement {

    private static final short PRIMITIVES_SIZE =
        (short)(2 * Element.SIZE_BOOLEAN + 7 * Element.SIZE_SHORT + 8 * Element.SIZE_BYTE);
    private static final short OBJECTS_COUNT_WITHOUT_ARRAYS = 14;

    static Element save(final Persistent data) {
        final Element element =
            UpgradeManager.createElement(Element.TYPE_SIMPLE, PRIMITIVES_SIZE,
                                         (short)(OBJECTS_COUNT_WITHOUT_ARRAYS
                                                 + data.pgp_keys.length
                                                 + data.fingerprints.length));
        element.write(data.isTerminated)
            .write((byte)data.pgp_keys.length)
            .write((byte)data.fingerprints.length)
            .write(data.login_length)
            .write(data.url_length)
            .write(data.name_length)
            .write(data.lang_length)
            .write(data.sex)
            .write(data.do_0101_length)
            .write(data.do_0102_length)
            .write(data.do_0103_length)
            .write(data.do_0104_length)
            .write(data.key_derivation_function_length)
            .write(data.user_pin_length)
            .write(data.user_pin_force_verify_signature)
            .write(data.user_puk_length)
            .write(data.admin_pin_length);
        for(byte i = 0; i < data.pgp_keys.length; ++i) {
            element.write(PGPKeyElement.save(data.pgp_keys[i]));
        }
        for(byte i = 0; i < data.fingerprints.length; ++i) {
            element.write(FingerprintElement.save(data.fingerprints[i]));
        }
        return element.write(data.login)
            .write(data.url)
            .write(data.name)
            .write(data.lang)
            .write(data.digital_signature_counter)
            .write(data.do_0101)
            .write(data.do_0102)
            .write(data.do_0103)
            .write(data.do_0104)
            .write(data.key_derivation_function)
            .write(data.user_pin)
            .write(data.user_puk)
            .write(data.admin_pin)
            .write(data.aes_key);
    }

    static Persistent restore(final Element element) {
        element.initRead();
        final boolean isTerminated = element.readBoolean();
        final PGPKey[] pgp_keys = new PGPKey[element.readByte()];
        final Fingerprint[] fingerprints = new Fingerprint[element.readByte()];
        for(byte i = 0; i < pgp_keys.length; ++i) {
            pgp_keys[i] = PGPKeyElement.restore((Element)element.readObject());
        }
        for(byte i = 0; i < fingerprints.length; ++i) {
            fingerprints[i] = FingerprintElement.restore((Element)element.readObject());
        }
        final Persistent data = new Persistent((byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               pgp_keys,
                                               fingerprints,
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (byte[])element.readObject(),
                                               (OwnerPIN)element.readObject(),
                                               (OwnerPIN)element.readObject(),
                                               (OwnerPIN)element.readObject());
        data.aes_key = (AESKey)element.readObject();
        data.isTerminated = isTerminated;
        data.login_length = element.readShort();
        data.url_length = element.readShort();
        data.name_length = element.readByte();
        data.lang_length = element.readByte();
        data.sex = element.readByte();
        data.do_0101_length = element.readShort();
        data.do_0102_length = element.readShort();
        data.do_0103_length = element.readShort();
        data.do_0104_length = element.readShort();
        data.key_derivation_function_length = element.readShort();
        data.user_pin_length = element.readByte();
        data.user_pin_force_verify_signature = element.readBoolean();
        data.user_puk_length = element.readByte();
        data.admin_pin_length = element.readByte();
        return data;
    }
}
