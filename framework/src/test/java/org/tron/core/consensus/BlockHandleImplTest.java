package org.tron.core.consensus;

import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyLong;
import static org.tron.core.config.Parameter.ChainConstant.BLOCK_SIZE;

import com.google.protobuf.ByteString;
import java.lang.reflect.Field;
import java.util.concurrent.atomic.AtomicLong;
import org.junit.Assert;
import org.junit.Test;
import org.mockito.Mockito;
import org.tron.common.utils.Sha256Hash;
import org.tron.consensus.Consensus;
import org.tron.core.ChainBaseManager;
import org.tron.core.capsule.BlockCapsule;
import org.tron.core.db.Manager;
import org.tron.core.net.BlockSizeLimit;
import org.tron.core.net.TronNetDelegate;
import org.tron.core.net.TronNetService;
import org.tron.core.store.DynamicPropertiesStore;

public class BlockHandleImplTest {

  @Test
  public void producedBlockAppliesTheBlockSizeLimitItSets() throws Exception {
    BlockCapsule block = new BlockCapsule(1, Sha256Hash.ZERO_HASH, 0L, ByteString.EMPTY);
    AtomicLong maxBlockSize = new AtomicLong(BLOCK_SIZE);
    DynamicPropertiesStore properties = Mockito.mock(DynamicPropertiesStore.class);
    Mockito.when(properties.getMaxBlockSize()).thenAnswer(invocation -> maxBlockSize.get());
    Manager manager = Mockito.mock(Manager.class);
    Mockito.when(manager.generateBlock(any(), anyLong(), anyLong())).thenReturn(block);
    // The produced block is the maintenance block that applies a new MAX_BLOCK_SIZE value.
    Mockito.doAnswer(invocation -> {
      maxBlockSize.set(5_000_000L);
      return null;
    }).when(manager).pushBlock(block);
    ChainBaseManager chainBaseManager = Mockito.mock(ChainBaseManager.class);
    Mockito.when(chainBaseManager.getDynamicPropertiesStore()).thenReturn(properties);
    TronNetDelegate tronNetDelegate = new TronNetDelegate();
    setField(tronNetDelegate, "chainBaseManager", chainBaseManager);

    BlockHandleImpl blockHandle = new BlockHandleImpl();
    setField(blockHandle, "manager", manager);
    setField(blockHandle, "tronNetService", Mockito.mock(TronNetService.class));
    setField(blockHandle, "tronNetDelegate", tronNetDelegate);
    setField(blockHandle, "consensus", Mockito.mock(Consensus.class));
    try {
      Assert.assertSame(block, blockHandle.produce(null, 0L, 0L));
      Mockito.verify(manager).pushBlock(block);
      Assert.assertEquals(5_001_000, BlockSizeLimit.getMaxBlockMessageSize());
    } finally {
      BlockSizeLimit.update(BLOCK_SIZE);
    }
  }

  private static void setField(Object target, String name, Object value) throws Exception {
    Field field = target.getClass().getDeclaredField(name);
    field.setAccessible(true);
    field.set(target, value);
  }
}
