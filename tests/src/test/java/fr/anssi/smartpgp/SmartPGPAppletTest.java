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

import static org.junit.Assert.assertArrayEquals;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import com.licel.jcardsim.base.Simulator;
import java.util.Arrays;
import javacard.framework.AID;
import javacard.framework.Applet;
import javacard.framework.ISO7816;
import org.junit.Test;

public class SmartPGPAppletTest {

    static final byte[] INSTANCE_AID = {
        (byte)0xD2, (byte)0x76, (byte)0x00, (byte)0x01, (byte)0x24, (byte)0x01,
        (byte)0x03, (byte)0x04, (byte)0xAF, (byte)0xAF,
        (byte)0x00, (byte)0x00, (byte)0x00, (byte)0x01, (byte)0x00, (byte)0x00
    };
    static final byte[] USER_PIN = "123456".getBytes();
    static final byte[] ADMIN_PIN = "12345678".getBytes();

    static final short SW_NO_ERROR = ISO7816.SW_NO_ERROR;

    static AID aid() {
        return new AID(INSTANCE_AID, (short)0, (byte)INSTANCE_AID.length);
    }

    static Simulator install(final Class<? extends Applet> appletClass) {
        final Simulator simulator = new Simulator();
        final byte[] params = new byte[INSTANCE_AID.length + 1];
        params[0] = (byte)INSTANCE_AID.length;
        System.arraycopy(INSTANCE_AID, 0, params, 1, INSTANCE_AID.length);
        simulator.installApplet(aid(), appletClass, params, (short)0, (byte)params.length);
        assertTrue(simulator.selectApplet(aid()));
        return simulator;
    }

    static byte[] command(final int ins, final int p1, final int p2, final byte[] data) {
        if(data.length == 0) {
            return new byte[] { 0x00, (byte)ins, (byte)p1, (byte)p2, 0x00 };
        }
        final byte[] apdu = new byte[5 + data.length + 1];
        apdu[1] = (byte)ins;
        apdu[2] = (byte)p1;
        apdu[3] = (byte)p2;
        apdu[4] = (byte)data.length;
        System.arraycopy(data, 0, apdu, 5, data.length);
        return apdu;
    }

    static short sw(final byte[] response) {
        return (short)(((response[response.length - 2] & 0xff) << 8)
                       | (response[response.length - 1] & 0xff));
    }

    static byte[] body(final byte[] response) {
        return Arrays.copyOf(response, response.length - 2);
    }

    static byte[] send(final Simulator simulator, final byte[] apdu) {
        final byte[] response = simulator.transmitCommand(apdu);
        assertEquals(SW_NO_ERROR, sw(response));
        return body(response);
    }

    static byte[] getData(final Simulator simulator, final int tag) {
        return send(simulator, command(0xCA, tag >> 8, tag & 0xff, new byte[0]));
    }

    static void verify(final Simulator simulator, final int pw, final byte[] pin) {
        send(simulator, command(0x20, 0x00, pw, pin));
    }

    @Test
    public void verifiesDefaultPins() {
        final Simulator simulator = install(SmartPGPApplet.class);
        verify(simulator, 0x81, USER_PIN);
        verify(simulator, 0x82, USER_PIN);
        verify(simulator, 0x83, ADMIN_PIN);
        final byte[] aid = getData(simulator, 0x004F);
        assertArrayEquals(INSTANCE_AID, aid);
    }
}
