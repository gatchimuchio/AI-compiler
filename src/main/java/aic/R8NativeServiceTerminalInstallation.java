package aic;

import aic.R8GuardChannel.Ref;
import aic.R8LinuxServiceRuntimeRoot.Site;
import aic.R8NativeLedgerBootstrap.Region;
import java.util.Objects;

/** Published provider and protected terminal-table placement for a native service callback. */
interface R8NativeServiceTerminalInstallation {
    Site site();
    Ref physicalRegistration();
    Region providerRow();
    long directoryGeneration();
    long directoryGate();
    byte[] providerImage();

    record Entry(Site site,Ref physicalRegistration,Region providerRow,long directoryGeneration,long directoryGate,byte[] providerImage)
            implements R8NativeServiceTerminalInstallation {
        public Entry {
            Objects.requireNonNull(site);
            Objects.requireNonNull(physicalRegistration);
            Objects.requireNonNull(providerRow);
            providerImage=providerImage.clone();
            if(directoryGeneration<=0||directoryGate<=0||providerImage.length!=providerRow.bytes())
                throw new AicException("E_ENFORCEMENT_UNAVAILABLE","Actual native service terminal placement differs");
        }
        @Override public byte[] providerImage(){return providerImage.clone();}
    }
}
