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

import javacard.framework.ISO7816;
import javacard.framework.ISOException;
import org.globalplatform.upgrade.Element;
import org.globalplatform.upgrade.OnUpgradeListener;
import org.globalplatform.upgrade.UpgradeManager;

public final class UpgradableSmartPGPApplet extends SmartPGPApplet implements OnUpgradeListener {

    private static final short FORMAT_VERSION = (short)1;

    private UpgradableSmartPGPApplet(final Persistent data) {
        super(data);
    }

    public static void install(byte[] buf, short off, byte len) {
        final Persistent data = UpgradeManager.isUpgrading() ? null : new Persistent();
        new UpgradableSmartPGPApplet(data).register(buf, (short)(off + 1), buf[off]);
    }

    public Element onSave() {
        return UpgradeManager.createElement(Element.TYPE_SIMPLE, Element.SIZE_SHORT, (short)1)
            .write(FORMAT_VERSION)
            .write(PersistentElement.save(data));
    }

    public void onCleanup() {
    }

    public void onRestore(final Element root) {
        root.initRead();
        if(root.readShort() != FORMAT_VERSION) {
            ISOException.throwIt(ISO7816.SW_DATA_INVALID);
        }
        data = PersistentElement.restore((Element)root.readObject());
    }

    public void onConsolidate() {
    }
}
