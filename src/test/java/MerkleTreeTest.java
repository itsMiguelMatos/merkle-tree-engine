import java.util.*;
public class MerkleTreeTest {
    static void check(boolean b) { if (!b) throw new AssertionError(); }
    public static void main(String[] args) {
        for (int n : new int[]{1,2,3,5,16,31}) {
            var records = new ArrayList<byte[]>();
            for (int i=0;i<n;i++) records.add(("record-"+i).getBytes());
            var tree = new MerkleTree(records);
            for (int i=0;i<n;i++) {
                var p = tree.prove(i);
                check(MerkleTree.verify(records.get(i),p,tree.root(),n));
                check(!MerkleTree.verify("tampered".getBytes(),p,tree.root(),n));
                check(!MerkleTree.verify(records.get(i),p,tree.root(),n+1));
            }
        }
        System.out.println("MerkleTreeTest OK");
    }
}
