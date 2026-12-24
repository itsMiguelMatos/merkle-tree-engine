import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.*;

/** SHA-256 inclusion proofs for an ordered, nonempty collection of byte records. */
public final class MerkleTree {
    public record Step(String sibling, boolean siblingOnLeft) {
        public Step { Objects.requireNonNull(sibling); }
    }
    public record Proof(int index, int count, List<Step> steps) {
        public Proof { steps = List.copyOf(steps); }
    }
    private final List<List<byte[]>> levels = new ArrayList<>();
    public MerkleTree(List<byte[]> records) {
        if (records.isEmpty()) throw new IllegalArgumentException("empty tree");
        var row = new ArrayList<byte[]>();
        for (byte[] record : records) row.add(hash((byte)0, record));
        levels.add(row);
        while (row.size() > 1) {
            var next = new ArrayList<byte[]>();
            for (int i = 0; i < row.size(); i += 2)
                next.add(hash((byte)1, row.get(i), row.get(Math.min(i+1, row.size()-1))));
            levels.add(next);
            row = next;
        }
    }
    private static byte[] hash(byte domain, byte[]... pieces) {
        try {
            var md = MessageDigest.getInstance("SHA-256");
            md.update(domain);
            for (byte[] p : pieces) md.update(p);
            return md.digest();
        } catch (NoSuchAlgorithmException e) { throw new AssertionError(e); }
    }
    private static String hex(byte[] bytes) { return HexFormat.of().formatHex(bytes); }
    public String root() { return hex(levels.get(levels.size()-1).get(0)); }
    /** Commitment binds the record count as well as the existing root. */
    public String commitment() {
        return commitment(root(), levels.get(0).size());
    }
    private static String commitment(String root,int count){
        return hex(hash((byte)2,java.nio.ByteBuffer.allocate(4).putInt(count).array(),HexFormat.of().parseHex(root)));
    }
    public static boolean verifyCommitment(byte[] record,Proof proof,String root,String trustedCommitment){
        if(proof==null||root==null||trustedCommitment==null||root.length()!=64)return false;
        try{return commitment(root,proof.count()).equalsIgnoreCase(trustedCommitment)&&verify(record,proof,root,proof.count());}
        catch(IllegalArgumentException e){return false;}
    }
    public Proof prove(int index) {
        int count = levels.get(0).size();
        Objects.checkIndex(index, count);
        var steps = new ArrayList<Step>();
        int pos = index;
        for (int l = 0; l < levels.size()-1; l++) {
            var row = levels.get(l);
            int sibling = Math.min(pos ^ 1, row.size()-1);
            steps.add(new Step(hex(row.get(sibling)), sibling < pos));
            pos /= 2;
        }
        return new Proof(index, count, steps);
    }
    /** Count must come from trusted metadata: duplicate-last padding alone does not bind it. */
    public static boolean verify(byte[] record, Proof proof, String expectedRoot, int trustedCount) {
        if (record == null || proof == null || expectedRoot == null || trustedCount != proof.count() || trustedCount < 1 ||
            proof.index() < 0 || proof.index() >= trustedCount) return false;
        byte[] value = hash((byte)0, record);
        int pos = proof.index(), width = trustedCount, cursor = 0;
        try {
            while (width > 1) {
                if (cursor >= proof.steps().size()) return false;
                var step = proof.steps().get(cursor++);
                byte[] sibling = HexFormat.of().parseHex(step.sibling());
                boolean left = (pos & 1) != 0;
                if (sibling.length != 32 || left != step.siblingOnLeft()) return false;
                if (!left && pos == width-1 && !Arrays.equals(sibling, value)) return false;
                value = left ? hash((byte)1, sibling, value) : hash((byte)1, value, sibling);
                pos /= 2;
                width = width/2 + width%2;
            }
            return cursor == proof.steps().size() && hex(value).equalsIgnoreCase(expectedRoot);
        } catch (IllegalArgumentException e) { return false; }
    }
    public static void main(String[] args) {
        var records = List.of("invoice-16".getBytes(), "invoice-17".getBytes(), "invoice-18".getBytes());
        var tree = new MerkleTree(records);
        System.out.println("Root: " + tree.root());
        var proof = tree.prove(2);
        System.out.println("Proof for record 2: " + proof.steps());
        System.out.println("Verified: " + verify(records.get(2), proof, tree.root(), 3));
    }
}
