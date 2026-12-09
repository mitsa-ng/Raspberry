package dev.raspberry.dexpatch;

import com.android.tools.smali.dexlib2.AccessFlags;
import com.android.tools.smali.dexlib2.Opcode;
import com.android.tools.smali.dexlib2.Opcodes;
import com.android.tools.smali.dexlib2.builder.Label;
import com.android.tools.smali.dexlib2.builder.MutableMethodImplementation;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderArrayPayload;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction11x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction12x;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction20t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21s;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction21t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction22t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31c;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction31t;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction3rc;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderInstruction51l;
import com.android.tools.smali.dexlib2.builder.instruction.BuilderPackedSwitchPayload;
import com.android.tools.smali.dexlib2.iface.ClassDef;
import com.android.tools.smali.dexlib2.iface.Method;
import com.android.tools.smali.dexlib2.iface.MethodImplementation;
import com.android.tools.smali.dexlib2.iface.instruction.FiveRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.Instruction;
import com.android.tools.smali.dexlib2.iface.instruction.OneRegisterInstruction;
import com.android.tools.smali.dexlib2.iface.instruction.RegisterRangeInstruction;
import com.android.tools.smali.dexlib2.immutable.ImmutableClassDef;
import com.android.tools.smali.dexlib2.immutable.ImmutableDexFile;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethod;
import com.android.tools.smali.dexlib2.immutable.ImmutableMethodParameter;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference;
import com.android.tools.smali.dexlib2.immutable.reference.ImmutableStringReference;
import com.android.tools.smali.dexlib2.writer.io.FileDataStore;
import com.android.tools.smali.dexlib2.writer.pool.DexPool;
import java.io.File;
import java.nio.file.Files;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Synthetic DEX. No APK. Proves branch targets, try handlers, and the prefix gate survive a write. */
final class SelfTest {
    private SelfTest() {}

    static void run() throws Exception {
        File dir = Files.createTempDirectory("dexpatch-selftest").toFile();
        File dex = new File(dir, "synth.dex");
        Method gate = gateMethod();
        Method hook = hookMethod();
        Method skip = skipMethod();
        Method rewrite = rewriteMethod();
        Method rewriteStatic = rewriteStaticMethod();
        write(dex, List.of(gate, hook, skip, rewrite, rewriteStatic));
        var loaded = Main.load(dex.getPath());
        if (!new String(Files.readAllBytes(dex.toPath()), 4, 3,
                java.nio.charset.StandardCharsets.US_ASCII).equals("035")) {
            fail("synthetic minimum-API DEX format");
        }
        File roundtrip = new File(dir, "format-preserved.dex");
        Main.writeChecked(loaded, roundtrip, Main.Counts.of(loaded));
        Main.verify(dex.getPath(), roundtrip.getPath());
        File modern = new File(dir, "format-upgraded.dex");
        Main.writeChecked(new ImmutableDexFile(Opcodes.forApi(33), loaded.getClasses()),
                modern, Main.Counts.of(loaded));
        try {
            Main.verify(dex.getPath(), modern.getPath());
            fail("accepted DEX format upgrade");
        } catch (IllegalStateException e) {
            if (!"dex format changed".equals(e.getMessage())) {
                throw e;
            }
        }
        gate = find(loaded, "gate");
        hook = find(loaded, "hook");
        skip = find(loaded, "skip");
        rewrite = find(loaded, "rewrite");
        rewriteStatic = find(loaded, "rewriteStatic");

        List<String> gateBefore = codeRows(gate);
        List<String> hookBefore = codeRows(hook);
        List<String> skipBefore = codeRows(skip);
        List<String> rewriteBefore = codeRows(rewrite);
        List<String> staticBefore = codeRows(rewriteStatic);

        File out = new File(dir, "synth-patched.dex");
        write(out, List.of(
                copy(gate, Edits.prefixGate(gate.getImplementation(), 11)),
                copy(hook, Edits.insertHookBefore(hook.getImplementation(), "anchor")),
                copy(skip, Edits.skipConstBranch(skip, skip.getImplementation(), 20000)),
                copy(rewrite, Edits.prefixRewrite(rewrite, rewrite.getImplementation(), 0)),
                copy(rewriteStatic, Edits.prefixRewrite(rewriteStatic, rewriteStatic.getImplementation(), 1))));
        var back = Main.load(out.getPath());

        List<String> gateAfter = Semantic.rows(find(back, "gate").getImplementation());
        if (!gateAfter.get(1).contains("beforeNative") || !gateAfter.get(3).contains("->" + Edits.GATE_INSNS)) {
            fail("gate prefix " + gateAfter.get(3));
        }
        if (!gateAfter.subList(Edits.GATE_INSNS, Edits.GATE_INSNS + gateBefore.size()).equals(shift(gateBefore, Edits.GATE_INSNS))) {
            fail("gate tail");
        }
        if (!tryRows(gateAfter).equals(shiftTry(tryRows(Semantic.rows(gate.getImplementation())), Edits.GATE_INSNS))) {
            fail("gate handlers " + tryRows(gateAfter));
        }

        List<String> hookAfter = Semantic.rows(find(back, "hook").getImplementation());
        int anchor = indexOf(hookBefore, "anchor");
        if (!hookAfter.get(anchor - 1).startsWith("IGET") || !hookAfter.get(anchor).contains("afterGameLoad")) {
            fail("hook insert point anchor=" + anchor + " prev=" + hookAfter.get(anchor - 1) + " at=" + hookAfter.get(anchor));
        }
        if (!hookAfter.get(anchor + Edits.HOOK_INSNS).contains("anchor")) {
            fail("anchor not shifted by hook");
        }
        if (!contains(hookAfter, "Throwable;@")) {
            fail("hook handler missing");
        }
        if (!hookAfter.subList(0, anchor).equals(hookBefore.subList(0, anchor))) {
            fail("hook prefix drift");
        }

        List<String> skipAfter = Semantic.rows(find(back, "skip").getImplementation());
        int compare = Edits.requestCompareIndex(skip, skip.getImplementation(), 20000);
        if (compare == 1 || skipBefore.get(compare - 1).contains("a=0")) {
            fail("unrelated 20000 selected at " + compare);
        }
        if (!skipAfter.get(compare).startsWith("GOTO") || !target(skipAfter.get(compare)).equals(target(skipBefore.get(compare)))) {
            fail("skip target changed " + skipAfter.get(compare) + " vs " + skipBefore.get(compare));
        }
        if (!skipAfter.get(1).startsWith("CONST") || !skipAfter.get(3).startsWith("IF_NE") || !target(skipAfter.get(3)).equals(target(skipBefore.get(3)))) {
            fail("unrelated 20000 rewritten " + skipAfter.subList(0, 4));
        }
        Main.checkEdited(asActivityResult(skip), asActivityResult(find(back, "skip")));

        List<String> rewriteAfter = Semantic.rows(find(back, "rewrite").getImplementation());
        int rewriteReg = Edits.paramRegister(rewrite, rewrite.getImplementation(), 0);
        if (!rewriteAfter.get(0).contains("n=1:" + rewriteReg + ",") || !rewriteAfter.get(1).equals("MOVE_RESULT_OBJECT a=" + rewriteReg)) {
            fail("rewrite register " + rewriteAfter.get(0) + " / " + rewriteAfter.get(1));
        }
        if (!rewriteAfter.subList(Edits.REWRITE_INSNS, Edits.REWRITE_INSNS + rewriteBefore.size()).equals(shift(rewriteBefore, Edits.REWRITE_INSNS))) {
            fail("rewrite tail");
        }
        if (!tryRows(rewriteAfter).equals(shiftTry(tryRows(Semantic.rows(rewrite.getImplementation())), Edits.REWRITE_INSNS))) {
            fail("rewrite handlers " + tryRows(rewriteAfter));
        }

        List<String> staticAfter = Semantic.rows(find(back, "rewriteStatic").getImplementation());
        int stringReg = Edits.paramRegister(rewriteStatic, rewriteStatic.getImplementation(), 1);
        int viewReg = Edits.paramRegister(rewriteStatic, rewriteStatic.getImplementation(), 0);
        if (stringReg == viewReg || !staticAfter.get(0).contains("n=1:" + stringReg + ",") || staticAfter.get(0).contains("n=1:" + viewReg + ",")) {
            fail("static rewrite used v" + viewReg + " not v" + stringReg + " " + staticAfter.get(0));
        }
        if (!staticAfter.get(1).equals("MOVE_RESULT_OBJECT a=" + stringReg)) {
            fail("static move " + staticAfter.get(1));
        }
        if (!staticAfter.subList(Edits.REWRITE_INSNS, Edits.REWRITE_INSNS + staticBefore.size()).equals(shift(staticBefore, Edits.REWRITE_INSNS))) {
            fail("static tail");
        }
        Main.checkEdited(asSetCookie(rewriteStatic), asSetCookie(find(back, "rewriteStatic")));
        try {
            Main.checkEdited(asSetCookie(rewriteStatic), copy(asSetCookie(rewriteStatic), Edits.prefixRewrite(asSetCookie(rewriteStatic), rewriteStatic.getImplementation(), 0)));
            fail("webview register accepted");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("edit check failed")) {
                fail(e.getMessage());
            }
        }

        deviceUuidAsserts();
        substringIsNotAnEdit();
        verifyIgnoresSubstring(dir);
        runShape(dir);
        operandDrift(dir);
        editedTailIsNotASubstring(dir);
        noticeRouting(dir);
        editTextClip(dir);
        fileProviderEdit(dir);
        System.out.println("selftest ok");
    }

    /**
     * Stock FileProvider constants: a low register, a high register (range form) and a jumbo
     * const-string each get the call; an unrelated constant does not. The verify round trip
     * accepts the edit and rejects an unedited copy.
     */
    private static void fileProviderEdit(File dir) throws Exception {
        MutableMethodImplementation body = new MutableMethodImplementation(20);
        body.addInstruction(Refs.constString(3, Edits.STOCK_FILE_PROVIDER));
        body.addInstruction(Refs.constString(18, Edits.STOCK_FILE_PROVIDER));
        body.addInstruction(new BuilderInstruction31c(Opcode.CONST_STRING_JUMBO, 4,
                new ImmutableStringReference(Edits.STOCK_FILE_PROVIDER)));
        body.addInstruction(Refs.constString(5, Edits.STOCK_FILE_PROVIDER + ".other"));
        body.addInstruction(Refs.retVoid());
        Method stock = method("fileProvider", "V", List.of(), body, true);
        MutableMethodImplementation other = new MutableMethodImplementation(1);
        other.addInstruction(Refs.constString(0, Edits.STOCK_FILE_PROVIDER + ".other"));
        other.addInstruction(Refs.retVoid());
        Method plain = method("plain", "V", List.of(), other, true);
        if (Edits.edit(plain) != null) {
            fail("unrelated constant edited");
        }

        MethodImplementation edited = Edits.edit(stock);
        if (edited == null) {
            fail("FileProvider constants not edited");
        }
        List<Instruction> insns = new ArrayList<>();
        for (Instruction insn : edited.getInstructions()) {
            insns.add(insn);
        }
        if (insns.size() != 11) {
            fail("edited FileProvider size " + insns.size());
        }
        fileProviderSite(insns, 0, 3, Opcode.INVOKE_STATIC);
        fileProviderSite(insns, 3, 18, Opcode.INVOKE_STATIC_RANGE);
        fileProviderSite(insns, 6, 4, Opcode.INVOKE_STATIC);
        if (Edits.isFileProviderCall(insns.get(9)) || Edits.isFileProviderCall(insns.get(10))) {
            fail("unrelated constant rewritten");
        }

        File orig = new File(dir, "fileprovider-orig.dex");
        write(orig, List.of(stock, plain));
        File patched = new File(dir, "fileprovider-patched.dex");
        write(patched, List.of(copy(stock, edited), plain));
        Main.verify(orig.getPath(), patched.getPath());
        boolean rejected = false;
        try {
            Main.verify(orig.getPath(), orig.getPath());
        } catch (IllegalStateException e) {
            rejected = true;
        }
        if (!rejected) {
            fail("unedited FileProvider constants accepted");
        }
    }

    /** One site: const-string vReg at, invoke-static (or /range) on vReg, then move-result-object vReg. */
    private static void fileProviderSite(List<Instruction> insns, int at, int reg, Opcode callOp) {
        if (!Edits.isStockAuthorityConst(insns.get(at)) || ((OneRegisterInstruction) insns.get(at)).getRegisterA() != reg) {
            fail("const at " + at);
        }
        Instruction call = insns.get(at + 1);
        boolean regOk = callOp == Opcode.INVOKE_STATIC_RANGE
                ? ((RegisterRangeInstruction) call).getStartRegister() == reg && ((RegisterRangeInstruction) call).getRegisterCount() == 1
                : ((FiveRegisterInstruction) call).getRegisterCount() == 1 && ((FiveRegisterInstruction) call).getRegisterC() == reg;
        if (call.getOpcode() != callOp || !Edits.isFileProviderCall(call) || !regOk) {
            fail("call at " + (at + 1) + " " + call.getOpcode());
        }
        Instruction move = insns.get(at + 2);
        if (move.getOpcode() != Opcode.MOVE_RESULT_OBJECT || ((OneRegisterInstruction) move).getRegisterA() != reg) {
            fail("move-result-object at " + (at + 2));
        }
    }

    /** Mirrors stock ArtsEditTextLayout.dispatchDraw: clipPath inside an Exception try; only the call target changes. */
    private static void editTextClip(File dir) throws Exception {
        MutableMethodImplementation impl = new MutableMethodImplementation(3);
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL,
                Refs.method("Landroid/graphics/Canvas;", "save", List.of(), "I"), 2));
        impl.addInstruction(Refs.iget(0, 1, new com.android.tools.smali.dexlib2.immutable.reference.ImmutableFieldReference(
                "Lcom/nhnarts/ArtsEditTextLayout;", "mClip", "Landroid/graphics/Path;")));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL, Refs.CANVAS_CLIP_PATH, 2, 0));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_SUPER,
                Refs.method("Landroid/widget/LinearLayout;", "dispatchDraw", List.of("Landroid/graphics/Canvas;"), "V"), 1, 2));
        impl.addInstruction(Refs.retVoid());
        impl.replaceInstruction(2, new BuilderInstruction21t(Opcode.IF_EQZ, 0, impl.newLabelForIndex(4)));
        impl.addCatch("Ljava/lang/Exception;", impl.newLabelForIndex(3), impl.newLabelForIndex(4), impl.newLabelForIndex(4));
        Method source = targetMethod("Lcom/nhnarts/ArtsEditTextLayout;", "dispatchDraw",
                List.of(new ImmutableMethodParameter("Landroid/graphics/Canvas;", Set(), "canvas")),
                "V", impl, AccessFlags.PROTECTED.getValue());
        File input = new File(dir, "clip-source.dex");
        File output = new File(dir, "clip-patched.dex");
        write(input, List.of(source));
        Method original = findKey(Main.load(input.getPath()), Semantic.key(source));
        MethodImplementation edit = Edits.edit(original);
        if (edit == null) {
            fail("edit-text clip edit missing");
        }
        write(output, List.of(copy(original, edit)));
        Method rewritten = findKey(Main.load(output.getPath()), Semantic.key(source));
        Main.checkEdited(original, rewritten);
        List<String> before = Semantic.rows(original.getImplementation());
        List<String> after = Semantic.rows(rewritten.getImplementation());
        if (!after.get(3).equals("INVOKE_STATIC ref=Ldev/raspberry/Raspberry;->clipEditText(Landroid/graphics/Canvas;Landroid/graphics/Path;)Z n=2:2,0,0,0,0")
                || before.size() != after.size()
                || !tryRows(after).equals(tryRows(before))
                || !target(after.get(2)).equals(target(before.get(2)))) {
            fail("edit-text clip semantics " + before + " / " + after);
        }
        for (int i = 0; i < before.size(); i++) {
            if (i != 3 && !before.get(i).equals(after.get(i))) {
                fail("edit-text clip drift at " + i + " " + after.get(i));
            }
        }
    }

    private static void noticeRouting(File dir) throws Exception {
        List<Method> source = List.of(
                noticeGetMethod(),
                noticeImageMethod(),
                noticeErrorMethod(),
                noticeInitMethod(),
                noticeTaskMethod());
        File input = new File(dir, "notice-source.dex");
        File output = new File(dir, "notice-patched.dex");
        write(input, source);
        var before = Main.load(input.getPath());
        List<Method> patched = new ArrayList<>();
        for (Method method : source) {
            Method original = findKey(before, Semantic.key(method));
            MethodImplementation edit = Edits.edit(original);
            if (edit == null) {
                fail("notice edit missing " + Semantic.key(original));
            }
            patched.add(copy(original, edit));
        }
        write(output, patched);
        var after = Main.load(output.getPath());
        for (Method method : source) {
            String key = Semantic.key(method);
            Method original = findKey(before, key);
            Method rewritten = findKey(after, key);
            Main.checkEdited(original, rewritten);
        }

        String imageKey = "Ljp/naver/common/android/notice/notification/ImageDownloadTask;->downloadImage()[B";
        List<String> imageBefore = Semantic.rows(findKey(before, imageKey).getImplementation());
        List<String> imageAfter = Semantic.rows(findKey(after, imageKey).getImplementation());
        if (!imageAfter.get(2).equals(imageBefore.get(2))
                || !imageAfter.get(6).startsWith("INVOKE_STATIC_RANGE")
                || !imageAfter.get(6).contains("openNoticeConnection")
                || !imageAfter.get(6).contains("range=20,1")
                || !tryRows(imageAfter).equals(tryRows(imageBefore))
                || !target(imageAfter.get(2)).equals(target(imageBefore.get(2)))) {
            fail("notice high-register range/branch/try semantics " + imageAfter);
        }
        if (!imageAfter.get(5).contains("Ljava/net/URL;-><init>")
                || !imageAfter.get(7).startsWith("MOVE_RESULT_OBJECT")) {
            fail("notice URL construction/result " + imageAfter);
        }

        String getKey = "Ljp/naver/common/android/notice/commons/CustomSimpleHttpClient;->get(Ljava/lang/String;Ljava/util/List;)Ljava/io/InputStream;";
        List<String> getBefore = Semantic.rows(findKey(before, getKey).getImplementation());
        List<String> getAfter = Semantic.rows(findKey(after, getKey).getImplementation());
        if (!getAfter.get(4).startsWith("INVOKE_STATIC")
                || !getAfter.get(4).contains("openNoticeConnection")
                || !getAfter.get(3).contains("Ljava/net/URL;-><init>")
                || !getAfter.get(5).startsWith("MOVE_RESULT_OBJECT")
                || !getBefore.get(3).contains("Ljava/net/URL;-><init>")
                || !getBefore.get(4).contains("Ljava/net/URL;->openConnection")) {
            fail("notice GET invocation semantics " + getBefore + " / " + getAfter);
        }
        String initKey = "Ljp/naver/lineplay/android/LineplayApplication;->initNotice()V";
        List<String> initAfter = Semantic.rows(findKey(after, initKey).getImplementation());
        if (!initAfter.get(0).contains("captureNoticeContext")
                || !initAfter.get(1).contains("LineNotice;->init")) {
            fail("notice context capture order " + initAfter);
        }

        String taskKey = "Ljp/naver/common/android/notice/notification/NotificationTask;->doInBackground([Ljava/lang/Void;)Ljp/naver/common/android/notice/model/NoticeCallbackResult;";
        List<String> taskBefore = Semantic.rows(findKey(before, taskKey).getImplementation());
        List<String> taskAfter = Semantic.rows(findKey(after, taskKey).getImplementation());
        List<String> beforeCode = codeRows(findKey(before, taskKey));
        List<String> afterCode = codeRows(findKey(after, taskKey));
        if (!afterCode.get(0).equals(beforeCode.get(0))
                || !taskAfter.get(1).contains("LineNoticeConfig;->getContext")
                || !taskAfter.get(2).contains("prepareNotice")
                || !afterCode.subList(3, afterCode.size()).equals(shift(beforeCode.subList(2, beforeCode.size()), 1))) {
            fail("notice task prefix/body " + taskBefore + " / " + taskAfter);
        }
        if (!tryRows(taskBefore).equals(List.of("try 1..2 -> Ljava/lang/Exception;@6"))
                || !tryRows(taskAfter).equals(List.of("try 1..3 -> Ljava/lang/Exception;@7"))) {
            fail("notice task exception boundary " + tryRows(taskBefore) + " / " + tryRows(taskAfter));
        }
    }

    private static Method noticeGetMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(6);
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Ljp/naver/common/android/notice/commons/CustomSimpleHttpClient;", "makeUrl",
                        List.of("Ljava/lang/String;", "Ljava/util/List;"), "Ljava/lang/String;"), 4, 5));
        impl.addInstruction(Refs.moveResultObj(4));
        impl.addInstruction(Refs.newInstance(0, "Ljava/net/URL;"));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_DIRECT,
                Refs.method("Ljava/net/URL;", "<init>", List.of("Ljava/lang/String;"), "V"), 0, 4));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL, Refs.URL_OPEN_CONNECTION, 0));
        impl.addInstruction(Refs.moveResultObj(1));
        impl.addInstruction(Refs.retObj(1));
        return targetMethod(
                "Ljp/naver/common/android/notice/commons/CustomSimpleHttpClient;", "get",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set(), "url"),
                        new ImmutableMethodParameter("Ljava/util/List;", Set(), "params")),
                "Ljava/io/InputStream;", impl, AccessFlags.PUBLIC.getValue());
    }

    /** Mimics the image URL constructor/open inside a branched try region using an incoming high register. */
    private static Method noticeImageMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(24);
        impl.addInstruction(Refs.const4(0, 0));
        impl.addInstruction(Refs.const16(23, 0));
        impl.addInstruction(Refs.const4(1, 0));
        impl.addInstruction(Refs.newInstance(20, "Ljava/net/URL;"));
        impl.addInstruction(Refs.constString(21, "https://notice.example/image"));
        impl.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_DIRECT_RANGE, 20, 2,
                Refs.method("Ljava/net/URL;", "<init>", List.of("Ljava/lang/String;"), "V")));
        impl.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_VIRTUAL_RANGE, 20, 1, Refs.URL_OPEN_CONNECTION));
        impl.addInstruction(Refs.moveResultObj(22));
        impl.addInstruction(Refs.const16(23, 0));
        impl.addInstruction(Refs.retObj(23));
        impl.addInstruction(Refs.const16(23, 0));
        impl.addInstruction(Refs.retObj(23));
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 22));
        impl.addInstruction(Refs.const16(23, 0));
        impl.addInstruction(Refs.retObj(23));
        impl.replaceInstruction(2, new BuilderInstruction21t(Opcode.IF_NEZ, 0, impl.newLabelForIndex(10)));
        impl.addCatch("Ljava/io/IOException;", impl.newLabelForIndex(3),
                impl.newLabelForIndex(10), impl.newLabelForIndex(12));
        return targetMethod(
                "Ljp/naver/common/android/notice/notification/ImageDownloadTask;", "downloadImage",
                List.of(), "[B", impl, AccessFlags.PRIVATE.getValue());
    }

    private static Method noticeErrorMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(10);
        impl.addInstruction(Refs.newInstance(4, "Ljava/net/URL;"));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_DIRECT,
                Refs.method("Ljava/net/URL;", "<init>", List.of("Ljava/lang/String;"), "V"), 4, 8));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL, Refs.URL_OPEN_CONNECTION, 4));
        impl.addInstruction(Refs.moveResultObj(5));
        impl.addInstruction(Refs.const4(0, 1));
        impl.addInstruction(new BuilderInstruction11x(Opcode.RETURN, 0));
        return targetMethod(
                "Ljp/naver/common/android/notice/log/ErrorLogAPIImpl;", "sendFailLog",
                List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set(), "url"),
                        new ImmutableMethodParameter("Ljava/lang/String;", Set(), "message")),
                "Z", impl, AccessFlags.PUBLIC.getValue() | AccessFlags.STATIC.getValue());
    }

    private static Method noticeInitMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(4);
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Ljp/naver/common/android/notice/LineNotice;", "init",
                        List.of("Landroid/content/Context;"), "V"), 3));
        impl.addInstruction(Refs.const4(0, 0));
        impl.addInstruction(Refs.retVoid());
        return targetMethod(
                "Ljp/naver/lineplay/android/LineplayApplication;", "initNotice",
                List.of(), "V", impl, AccessFlags.PRIVATE.getValue());
    }

    private static Method noticeTaskMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(2);
        impl.addInstruction(Refs.const4(0, 0));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC, Refs.NOTICE_GET_CONTEXT));
        impl.addInstruction(Refs.retObj(0));
        impl.addInstruction(Refs.retObj(0));
        impl.addInstruction(Refs.retObj(0));
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        impl.addInstruction(Refs.retObj(1));
        impl.replaceInstruction(3, new BuilderInstruction21t(Opcode.IF_EQZ, 0, impl.newLabelForIndex(5)));
        impl.addCatch("Ljava/lang/Exception;", impl.newLabelForIndex(1),
                impl.newLabelForIndex(2), impl.newLabelForIndex(6));
        return targetMethod(
                "Ljp/naver/common/android/notice/notification/NotificationTask;", "doInBackground",
                List.of(new ImmutableMethodParameter("[Ljava/lang/Void;", Set(), "params")),
                "Ljp/naver/common/android/notice/model/NoticeCallbackResult;", impl,
                AccessFlags.PROTECTED.getValue());
    }

    private static Method targetMethod(String cls, String name, List<ImmutableMethodParameter> params,
            String ret, MethodImplementation impl, int access) {
        return new ImmutableMethod(cls, name, params, ret, access, java.util.Set.of(), java.util.Set.of(), impl);
    }

    private static Method gateMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(12);
        impl.addInstruction(Refs.const4(0, 0));
        impl.addInstruction(Refs.newInstance(1, "Ljava/lang/RuntimeException;"));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_DIRECT, Refs.method("Ljava/lang/RuntimeException;", "<init>", List.of(), "V"), 1));
        impl.addInstruction(new BuilderInstruction11x(Opcode.THROW, 1));
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        impl.addInstruction(new BuilderInstruction20t(Opcode.GOTO_16, impl.newLabelForIndex(0)));
        impl.addInstruction(Refs.const16(0, 7));
        impl.addInstruction(Refs.retVoid());
        Label join = impl.newLabelForIndex(6);
        Label end = impl.newLabelForIndex(7);
        impl.replaceInstruction(0, new BuilderInstruction21t(Opcode.IF_NEZ, 0, join));
        impl.replaceInstruction(5, new BuilderInstruction20t(Opcode.GOTO_16, end));
        impl.addCatch("Ljava/lang/RuntimeException;", impl.newLabelForIndex(1), impl.newLabelForIndex(4), impl.newLabelForIndex(4));
        return method("gate", "V", List.of(), impl, false);
    }

    private static Method hookMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(4);
        impl.addInstruction(Refs.const4(0, 0));
        impl.addInstruction(Refs.const4(1, 1));
        impl.addInstruction(new BuilderInstruction11x(Opcode.THROW, 1));
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.iget(1, 3, new ImmutableFieldReference(
                "Ldev/raspberry/dexpatch/Synth;", "outer", "Landroid/app/Activity;")));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC, Refs.method("Ldev/raspberry/dexpatch/Marker;", "anchor", List.of(), "V")));
        impl.addInstruction(Refs.retVoid());
        Label join = impl.newLabelForIndex(5);
        impl.addInstruction(1, new BuilderInstruction21t(Opcode.IF_EQZ, 0, join));
        impl.addCatch("Ljava/lang/RuntimeException;", impl.newLabelForIndex(3), impl.newLabelForIndex(4), impl.newLabelForIndex(4));
        return method("hook", "V", List.of(), impl, false);
    }

    /** Earlier 20000 constants are not the request-code comparison. Request register is v3. */
    private static Method skipMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(6);
        impl.addInstruction(Refs.const16(0, 20000));
        impl.addInstruction(Refs.const4(1, 1));
        impl.addInstruction(Refs.const16(0, 20000));
        impl.addInstruction(Refs.const4(1, 2));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.const16(1, 20000));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.const4(0, 3));
        impl.addInstruction(Refs.retVoid());
        Label decoy = impl.newLabelForIndex(4);
        Label notEqual = impl.newLabelForIndex(8);
        impl.replaceInstruction(3, new BuilderInstruction22t(Opcode.IF_NE, 1, 0, decoy));
        impl.replaceInstruction(6, new BuilderInstruction22t(Opcode.IF_NE, 3, 1, notEqual));
        return method("skip", "V", List.of(
                new ImmutableMethodParameter("I", Set(), "requestCode"),
                new ImmutableMethodParameter("I", Set(), "resultCode"),
                new ImmutableMethodParameter("Landroid/content/Intent;", Set(), "data")), impl, false);
    }

    private static Method rewriteMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(4);
        impl.addInstruction(Refs.const4(0, 1));
        impl.addInstruction(Refs.const16(1, 5));
        impl.addInstruction(new BuilderInstruction11x(Opcode.THROW, 0));
        impl.addInstruction(Refs.retVoid());
        Label end = impl.newLabelForIndex(3);
        impl.addInstruction(1, new BuilderInstruction21t(Opcode.IF_EQZ, 0, end));
        impl.addCatch("Ljava/lang/RuntimeException;", impl.newLabelForIndex(2), impl.newLabelForIndex(3), impl.newLabelForIndex(3));
        return method("rewrite", "V", List.of(new ImmutableMethodParameter("Ljava/lang/String;", Set(), "url")), impl, false);
    }

    private static Method rewriteStaticMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(7);
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Landroid/net/Uri;", "parse", List.of("Ljava/lang/String;"), "Landroid/net/Uri;"), 6));
        impl.addInstruction(Refs.moveResultObj(0));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL,
                Refs.method("Landroid/webkit/WebView;", "loadUrl", List.of("Ljava/lang/String;"), "V"), 5, 6));
        impl.addInstruction(Refs.retVoid());
        return method("rewriteStatic", "V", List.of(
                new ImmutableMethodParameter("Landroid/webkit/WebView;", Set(), "view"),
                new ImmutableMethodParameter("Ljava/lang/String;", Set(), "url")), impl, true);
    }

    /**
     * Instance runnable: this is the last register, the body reads v0, an iget sits immediately
     * before the only cusCocosInit, and both load paths join there. Mirrors LinePlay$5.run.
     */
    private static Method runShapeMethod() {
        MutableMethodImplementation impl = new MutableMethodImplementation(12);
        impl.addInstruction(new BuilderInstruction12x(Opcode.MOVE, 1, 0));
        impl.addInstruction(Refs.const4(1, 1));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Ljava/lang/System;", "load", List.of("Ljava/lang/String;"), "V"), 1));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL,
                Refs.method("Ljava/lang/UnsatisfiedLinkError;", "printStackTrace", List.of(), "V"), 1));
        impl.addInstruction(Refs.constString(1, "game"));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Ljava/lang/System;", "loadLibrary", List.of("Ljava/lang/String;"), "V"), 1));
        impl.addInstruction(Refs.iget(1, 11, Refs.OUTER));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_VIRTUAL,
                Refs.method("Ljp/naver/lineplay/android/LinePlay;", "cusCocosInit", List.of(), "V"), 1));
        impl.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC,
                Refs.method("Ldev/raspberry/dexpatch/Marker;", "keepV0", List.of("I"), "V"), 0));
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(new BuilderInstruction11x(Opcode.MOVE_EXCEPTION, 1));
        impl.addInstruction(Refs.retVoid());
        impl.replaceInstruction(3, new BuilderInstruction20t(Opcode.GOTO_16, impl.newLabelForIndex(8)));
        impl.addCatch("Ljava/lang/UnsatisfiedLinkError;",
                impl.newLabelForIndex(2), impl.newLabelForIndex(3), impl.newLabelForIndex(4));
        impl.addCatch("Ljava/lang/UnsatisfiedLinkError;",
                impl.newLabelForIndex(7), impl.newLabelForIndex(8), impl.newLabelForIndex(12));
        int access = AccessFlags.PRIVATE.getValue() | AccessFlags.SYNTHETIC.getValue();
        return new ImmutableMethod("Ldev/raspberry/dexpatch/Synth;", "runShape", List.of(), "V",
                access, java.util.Set.of(), java.util.Set.of(), impl);
    }

    private static void runShape(File dir) throws Exception {
        File dex = new File(dir, "run.dex");
        write(dex, List.of(runShapeMethod()));
        Method orig = find(Main.load(dex.getPath()), "runShape");
        File out = new File(dir, "run-patched.dex");
        write(out, List.of(copy(orig, Edits.runGate(orig.getImplementation()))));
        List<String> rows = Semantic.rows(find(Main.load(out.getPath()), "runShape").getImplementation());
        List<String> code = new ArrayList<>();
        for (String row : rows) {
            if (!row.startsWith("try ")) {
                code.add(row);
            }
        }
        int gate = Edits.GATE_INSNS;
        int hook = Edits.HOOK_INSNS;
        int load = gate + 2;
        int loadGoto = gate + 3;
        int loadHandler = gate + 4;
        int loadLibrary = gate + 7;
        int join = gate + 8;
        int inserted = join + 1;
        int anchor = inserted + hook;
        int keep = anchor + 1;
        int later = gate + 12 + hook;
        if (!code.get(gate - 1).equals("RETURN_VOID") || !target(code.get(3)).equals("->" + gate)) {
            fail("false path does not return before body " + code.get(3) + " / " + code.get(gate - 1));
        }
        for (int i = 4; i < gate - 1; i++) {
            if (code.get(i).startsWith("GOTO") || code.get(i).startsWith("IF_")) {
                fail("false path branches " + code.get(i));
            }
        }
        for (int i = 0; i < gate; i++) {
            if (writes(code.get(i), 0)) {
                fail("true path clobbers v0 " + code.get(i));
            }
        }
        if (!code.get(gate).equals("MOVE a=1 b=0")) {
            fail("original v0 use not preserved " + code.get(gate));
        }
        if (!code.get(keep).contains("keepV0") || !code.get(keep).contains("n=1:0,")) {
            fail("v0 after anchor not preserved " + code.get(keep));
        }
        if (!code.get(inserted + 1).startsWith("GOTO") || !target(code.get(inserted + 1)).equals("->" + anchor)) {
            fail("hook goto misses anchor " + code.get(inserted + 1));
        }
        if (!code.get(inserted + 2).startsWith("MOVE_EXCEPTION") || !code.get(inserted + 2).contains("a=0")) {
            fail("v0 write is not off the true path " + code.get(inserted + 2));
        }
        if (!code.get(load).contains("Ljava/lang/System;->load(") || code.get(load).contains("loadLibrary")) {
            fail("load site " + code.get(load));
        }
        if (!target(code.get(loadGoto)).equals("->" + join) || !code.get(loadLibrary + 1).startsWith("IGET")) {
            fail("load paths miss join " + code.get(loadGoto) + " / " + code.get(loadLibrary + 1));
        }
        if (!code.get(inserted).contains("afterGameLoad") || !code.get(anchor).contains("cusCocosInit")) {
            fail("anchor not after inserted call " + code.get(inserted) + " / " + code.get(anchor));
        }
        int jumps = 0;
        for (String row : code) {
            if (row.startsWith("GOTO") && target(row).equals("->" + anchor)) {
                jumps++;
            }
        }
        if (jumps != 1) {
            fail("anchor reachable without the inserted call");
        }
        List<String> tries = tryRows(rows);
        String loadTry = "try " + load + ".." + loadGoto + " -> Ljava/lang/UnsatisfiedLinkError;@" + loadHandler;
        String libTry = "try " + loadLibrary + ".." + join + " -> Ljava/lang/UnsatisfiedLinkError;@" + later;
        String hookTry = "try " + inserted + ".." + (inserted + 1) + " -> Ljava/lang/Throwable;@" + (inserted + 2);
        if (!tries.contains(loadTry) || !tries.contains(libTry) || !tries.contains(hookTry) || tries.size() != 3) {
            fail("catches swallowed or moved " + tries + " expected " + List.of(loadTry, libTry, hookTry));
        }
    }

    private static boolean writes(String row, int reg) {
        if (row.startsWith("INVOKE")) {
            return false;
        }
        String needle = "a=" + reg;
        int at = row.indexOf(needle);
        if (at < 0) {
            return false;
        }
        int end = at + needle.length();
        return end == row.length() || row.charAt(end) == ' ';
    }

    private static void deviceUuidAsserts() {
        MutableMethodImplementation bad = new MutableMethodImplementation(1);
        bad.addInstruction(Refs.retObj(0));
        try {
            Edits.deviceUuid(bad);
            fail("deviceUuid replaced without getContext");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("getContext")) {
                fail(e.getMessage());
            }
        }
        MutableMethodImplementation ok = new MutableMethodImplementation(1);
        ok.addInstruction(Refs.invoke(Opcode.INVOKE_STATIC, Refs.GET_CONTEXT));
        ok.addInstruction(Refs.retObj(0));
        List<String> rows = Semantic.rows(Edits.deviceUuid(ok));
        if (!rows.get(0).contains("getContext") || !contains(rows, "deviceUuid")) {
            fail("deviceUuid body " + rows);
        }
    }

    private static void substringIsNotAnEdit() {
        String key = "Ldev/raspberry/dexpatch/Synth;->LoginWebMessageExtra(Landroid/os/Message;)V";
        if (Main.isEditedKey(key)) {
            fail("substring key is an edit");
        }
        MutableMethodImplementation body = new MutableMethodImplementation(1);
        body.addInstruction(Refs.retVoid());
        Method fake = method("LoginWebMessageExtra", "V",
                List.of(new ImmutableMethodParameter("Landroid/os/Message;", Set(), null)), body, false);
        try {
            Main.checkEdited(fake, fake);
            fail("substring key accepted as edit");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("not an edit")) {
                fail(e.getMessage());
            }
        }
    }

    private static void verifyIgnoresSubstring(File dir) throws Exception {
        MutableMethodImplementation body = new MutableMethodImplementation(2);
        body.addInstruction(Refs.const4(0, 1));
        body.addInstruction(Refs.retVoid());
        Method orig = method("LoginWebMessageExtra", "V",
                List.of(new ImmutableMethodParameter("Landroid/os/Message;", Set(), null)), body, false);
        MutableMethodImplementation changed = new MutableMethodImplementation(1);
        changed.addInstruction(Refs.retVoid());
        File a = new File(dir, "sub-a.dex");
        File b = new File(dir, "sub-b.dex");
        write(a, List.of(orig));
        write(b, List.of(copy(orig, changed)));
        try {
            Main.verify(a.getPath(), b.getPath());
            fail("substring method treated as edit");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("untouched drift")) {
                fail(e.getMessage());
            }
        }
    }

    private static Method asActivityResult(Method m) {
        return renamed(m, "Ljp/naver/lineplay/android/LinePlay;", "onActivityResult");
    }

    private static Method asSetCookie(Method m) {
        return renamed(m, "Ljp/naver/common/android/notice/util/LanLinkUtil;", "setCookieNLoadUrl");
    }

    private static Method renamed(Method m, String cls, String name) {
        return new ImmutableMethod(cls, name, ImmutableMethodParameter.immutableListOf(m.getParameters()),
                m.getReturnType(), m.getAccessFlags(), java.util.Set.of(), java.util.Set.of(), m.getImplementation());
    }

    private static java.util.Set<com.android.tools.smali.dexlib2.iface.Annotation> Set() {
        return java.util.Set.of();
    }

    private static Method method(String name, String ret, List<ImmutableMethodParameter> params, MethodImplementation impl, boolean stat) {
        int access = AccessFlags.PUBLIC.getValue();
        if (stat) {
            access |= AccessFlags.STATIC.getValue();
        }
        return new ImmutableMethod("Ldev/raspberry/dexpatch/Synth;", name, params, ret, access, java.util.Set.of(), java.util.Set.of(), impl);
    }

    private static Method copy(Method base, MethodImplementation impl) {
        return new ImmutableMethod(base.getDefiningClass(), base.getName(),
                ImmutableMethodParameter.immutableListOf(base.getParameters()),
                base.getReturnType(), base.getAccessFlags(), java.util.Set.of(), java.util.Set.of(), impl);
    }

    private static void write(File out, List<Method> methods) throws Exception {
        DexPool pool = new DexPool(Opcodes.forApi(23));
        Map<String, List<Method>> byClass = new LinkedHashMap<>();
        for (Method method : methods) {
            byClass.computeIfAbsent(method.getDefiningClass(), ignored -> new ArrayList<>()).add(method);
        }
        for (Map.Entry<String, List<Method>> entry : byClass.entrySet()) {
            ClassDef cls = new ImmutableClassDef(
                    entry.getKey(),
                    AccessFlags.PUBLIC.getValue(),
                    "Ljava/lang/Object;",
                    null, null, java.util.Set.of(), null, entry.getValue());
            pool.internClass(cls);
        }
        pool.writeTo(new FileDataStore(out));
    }

    private static Method findKey(com.android.tools.smali.dexlib2.iface.DexFile dex, String key) {
        for (ClassDef c : dex.getClasses()) {
            for (Method m : c.getMethods()) {
                if (Semantic.key(m).equals(key)) {
                    return m;
                }
            }
        }
        throw new IllegalStateException("missing " + key);
    }

    private static Method find(com.android.tools.smali.dexlib2.iface.DexFile dex, String name) {
        for (ClassDef c : dex.getClasses()) {
            for (Method m : c.getMethods()) {
                if (m.getName().equals(name)) {
                    return m;
                }
            }
        }
        throw new IllegalStateException("missing " + name);
    }

    private static List<String> tryRows(List<String> rows) {
        List<String> out = new ArrayList<>();
        for (String row : rows) {
            if (row.startsWith("try ")) {
                out.add(row);
            }
        }
        return out;
    }

    private static List<String> codeRows(Method m) {
        List<String> rows = new ArrayList<>();
        for (String row : Semantic.rows(m.getImplementation())) {
            if (!row.startsWith("try ") && !row.startsWith("regs ")) {
                rows.add(row);
            }
        }
        return rows;
    }

    /** Each operand the old row format ignored must fail verify on its own. */
    private static void operandDrift(File dir) throws Exception {
        drift(dir, "range", rangeMethod(0, 2), rangeMethod(1, 2));
        drift(dir, "wide", wideMethod(0x1_0000_0000L), wideMethod(0x2_0000_0000L));
        drift(dir, "switch", switchMethod(1, 0, 1), switchMethod(9, 1, 0));
        drift(dir, "array", arrayMethod(1, 2), arrayMethod(1, 3));
        drift(dir, "regs", regsMethod(2), regsMethod(3));
        List<String> eof = Semantic.rows(tryToEnd(true).getImplementation());
        List<String> mid = Semantic.rows(tryToEnd(false).getImplementation());
        if (eof.equals(mid) || !contains(eof, "try 0..2 ->")) {
            fail("try end-of-code not indexed " + eof + " vs " + mid);
        }
        drift(dir, "try", tryToEnd(true), tryToEnd(false));
    }

    private static void editedTailIsNotASubstring(File dir) throws Exception {
        MutableMethodImplementation body = new MutableMethodImplementation(1);
        body.addInstruction(Refs.retVoid());
        Method orig = renamed(method("LoginWeb", "V", List.of(), body, false),
                "Ljp/naver/lineplay/login/LoginAdapter;", "LoginWeb");
        MutableMethodImplementation fat = new MutableMethodImplementation(5);
        fat.addInstruction(Refs.retVoid());
        try {
            Main.checkEdited(orig, copy(orig, fat));
            fail("return-void register drift accepted");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("edit check failed")) {
                fail(e.getMessage());
            }
        }
        File dex = new File(dir, "rewrite-tail.dex");
        write(dex, List.of(rewriteStaticMethod()));
        Method rewrite = asSetCookie(find(Main.load(dex.getPath()), "rewriteStatic"));
        MutableMethodImplementation tail = new MutableMethodImplementation(Edits.prefixRewrite(rewrite, rewrite.getImplementation(), 1));
        tail.addInstruction(Refs.const4(0, 1));
        try {
            Main.checkEdited(rewrite, copy(rewrite, tail));
            fail("rewrite tail drift accepted");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("edit check failed")) {
                fail(e.getMessage());
            }
        }
    }

    private static void drift(File dir, String name, Method a, Method b) throws Exception {
        if (Semantic.rows(a.getImplementation()).equals(Semantic.rows(b.getImplementation()))) {
            fail(name + " canonical miss");
        }
        File left = new File(dir, name + "-a.dex");
        File right = new File(dir, name + "-b.dex");
        write(left, List.of(a));
        write(right, List.of(b));
        try {
            Main.verify(left.getPath(), right.getPath());
            fail(name + " drift accepted");
        } catch (IllegalStateException e) {
            if (!e.getMessage().contains("untouched drift")) {
                fail(name + " " + e.getMessage());
            }
        }
    }

    private static Method rangeMethod(int start, int count) {
        MutableMethodImplementation impl = new MutableMethodImplementation(4);
        impl.addInstruction(new BuilderInstruction3rc(Opcode.INVOKE_STATIC_RANGE, start, count,
                Refs.method("Ldev/raspberry/dexpatch/Marker;", "span", List.of("I", "I"), "V")));
        impl.addInstruction(Refs.retVoid());
        return method("span", "V", List.of(), impl, true);
    }

    private static Method wideMethod(long literal) {
        MutableMethodImplementation impl = new MutableMethodImplementation(2);
        impl.addInstruction(new BuilderInstruction51l(Opcode.CONST_WIDE, 0, literal));
        impl.addInstruction(Refs.retVoid());
        return method("wide", "V", List.of(), impl, true);
    }

    private static Method switchMethod(int firstKey, int left, int right) {
        MutableMethodImplementation impl = new MutableMethodImplementation(1);
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.replaceInstruction(2, new BuilderInstruction31t(Opcode.PACKED_SWITCH, 0, impl.newLabelForIndex(3)));
        impl.replaceInstruction(3, new BuilderPackedSwitchPayload(firstKey, List.of(
                impl.newLabelForIndex(left), impl.newLabelForIndex(right))));
        return method("sw", "V", List.of(), impl, true);
    }

    private static Method arrayMethod(int a, int b) {
        MutableMethodImplementation impl = new MutableMethodImplementation(1);
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.addInstruction(Refs.retVoid());
        impl.replaceInstruction(0, new BuilderInstruction31t(Opcode.FILL_ARRAY_DATA, 0, impl.newLabelForIndex(2)));
        impl.replaceInstruction(2, new BuilderArrayPayload(4, List.of(a, b)));
        return method("arr", "V", List.of(), impl, true);
    }

    private static Method regsMethod(int regs) {
        MutableMethodImplementation impl = new MutableMethodImplementation(regs);
        impl.addInstruction(Refs.retVoid());
        return method("regs", "V", List.of(), impl, true);
    }

    /** const/16 is 2 code units. End-of-code is not an instruction address and must still index. */
    private static Method tryToEnd(boolean toEnd) {
        MutableMethodImplementation impl = new MutableMethodImplementation(1);
        impl.addInstruction(new BuilderInstruction21s(Opcode.CONST_16, 0, 1));
        impl.addInstruction(Refs.retVoid());
        impl.addCatch("Ljava/lang/RuntimeException;",
                impl.newLabelForIndex(0),
                impl.newLabelForIndex(toEnd ? 2 : 1),
                impl.newLabelForIndex(1));
        return method("tried", "V", List.of(), impl, true);
    }

    private static List<String> shift(List<String> rows, int by) {
        List<String> out = new ArrayList<>();
        Pattern p = Pattern.compile("->(-?\\d+)");
        for (String row : rows) {
            Matcher m = p.matcher(row);
            StringBuffer sb = new StringBuffer();
            while (m.find()) {
                int n = Integer.parseInt(m.group(1));
                m.appendReplacement(sb, "->" + (n < 0 ? n : n + by));
            }
            m.appendTail(sb);
            out.add(sb.toString());
        }
        return out;
    }

    private static List<String> shiftTry(List<String> rows, int by) {
        List<String> out = new ArrayList<>();
        Pattern p = Pattern.compile("try (\\d+)\\.\\.(\\d+) -> ([^@]*)@(-?\\d+)");
        for (String row : rows) {
            Matcher m = p.matcher(row);
            if (!m.matches()) {
                throw new IllegalStateException(row);
            }
            out.add("try " + (Integer.parseInt(m.group(1)) + by) + ".." + (Integer.parseInt(m.group(2)) + by)
                    + " -> " + m.group(3) + "@" + (Integer.parseInt(m.group(4)) + by));
        }
        return out;
    }

    private static int indexOf(List<String> rows, String needle) {
        for (int i = 0; i < rows.size(); i++) {
            if (rows.get(i).contains(needle)) {
                return i;
            }
        }
        throw new IllegalStateException("no " + needle);
    }

    private static String target(String row) {
        int at = row.indexOf("->");
        if (at < 0) {
            return "";
        }
        int end = at + 2;
        while (end < row.length() && (Character.isDigit(row.charAt(end)) || row.charAt(end) == '-')) {
            end++;
        }
        return row.substring(at, end);
    }

    private static boolean contains(List<String> rows, String needle) {
        for (String row : rows) {
            if (row.contains(needle)) {
                return true;
            }
        }
        return false;
    }

    private static void fail(String msg) {
        throw new IllegalStateException(msg);
    }
}
