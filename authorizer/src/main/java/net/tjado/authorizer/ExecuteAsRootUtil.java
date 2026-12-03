/**
 * Authorizer
 *
 *  Copyright 2016 by Tjado Mäcke <tjado@maecke.de>
 *  Licensed under GNU General Public License 3.0.
 *
 * @license GPL-3.0 <https://opensource.org/licenses/GPL-3.0>
 */

package net.tjado.authorizer;

import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.File;
import java.io.IOException;
import android.util.Log;

public class ExecuteAsRootUtil
{
    private static final String[] SU_CANDIDATES = {
        "/data/adb/ap/bin/su",
        "/data/adb/ksu/bin/su",
        "/system/bin/su",
        "/system/xbin/su",
        "/sbin/su",
        "/debug_ramdisk/su",
        "/vendor/bin/su",
        "/su/bin/su"
    };

    public static Process startSuProcess(String extraCommand) throws IOException {
        for (String suBin : SU_CANDIDATES) {
            if (new File(suBin).exists()) {
                try {
                    if (extraCommand != null) {
                        return new ProcessBuilder(suBin, "-c", extraCommand).start();
                    }
                    return new ProcessBuilder(suBin).start();
                } catch (IOException ignored) {
                }
            }
        }
        String envPath = "PATH=\"$PATH:/data/adb/ap/bin:/data/adb/ksu/bin:/sbin:/debug_ramdisk:/system/bin:/system/xbin\"";
        if (extraCommand != null) {
            String escaped = extraCommand.replace("'", "'\\''");
            return new ProcessBuilder("/system/bin/sh", "-c", envPath + " exec su -c '" + escaped + "'").start();
        }
        return new ProcessBuilder("/system/bin/sh", "-c", envPath + " exec su").start();
    }

    public static boolean canRunRootCommands()
    {
        boolean retval = false;
        Process suProcess;

        try
        {
            suProcess = startSuProcess(null);

            DataOutputStream os = new DataOutputStream(suProcess.getOutputStream());
            DataInputStream osRes = new DataInputStream(suProcess.getInputStream());

            if (null != os && null != osRes)
            {
                os.writeBytes("id\n");
                os.flush();

                String currUid = osRes.readLine();
                boolean exitSu = false;
                if (null == currUid)
                {
                    retval = false;
                    exitSu = false;
                    Log.d("ROOT", "Can't get root access or denied by user");
                }
                else if (currUid.contains("uid=0"))
                {
                    retval = true;
                    exitSu = true;
                    Log.d("ROOT", "Root access granted");
                }
                else
                {
                    retval = false;
                    exitSu = true;
                    Log.d("ROOT", "Root access rejected: " + currUid);
                }

                if (exitSu)
                {
                    os.writeBytes("exit\n");
                    os.flush();
                }
            }
        }
        catch (Exception e)
        {
            retval = false;
            Log.d("ROOT", "Root access rejected [" + e.getClass().getName() + "] : " + e.getMessage());
        }

        return retval;
    }

    public static final boolean execute(String command)
    {
        boolean retval = false;

        try
        {
            if (command != null && command.length() > 0)
            {
                Process suProcess = startSuProcess(null);

                DataOutputStream os = new DataOutputStream(suProcess.getOutputStream());

                os.writeBytes(command);
                os.flush();

                os.writeBytes("exit\n");
                os.flush();

                try
                {
                    int suProcessRetval = suProcess.waitFor();
                    retval = (255 != suProcessRetval);
                }
                catch (Exception ex)
                {
                    Log.e("ROOT", "Error executing root action", ex);
                }
            }
        }
        catch (IOException ex)
        {
            Log.w("ROOT", "Can't get root access", ex);
        }
        catch (SecurityException ex)
        {
            Log.w("ROOT", "Can't get root access", ex);
        }
        catch (Exception ex)
        {
            Log.w("ROOT", "Error executing internal operation", ex);
        }

        return retval;
    }

}