package org.sllm.autopsy;

import java.awt.event.ActionEvent;
import javax.swing.AbstractAction;
import javax.swing.JOptionPane;
import org.openide.windows.WindowManager;
import org.sleuthkit.autopsy.casemodule.Case;

/** Tools 메뉴 → "sLLM 브라우저 분석". layer.xml 에서 등록한다. */
public final class OpenAgentAction extends AbstractAction {

    private static final long serialVersionUID = 1L;

    public OpenAgentAction() {
        super("sLLM 브라우저 분석");
    }

    @Override
    public void actionPerformed(ActionEvent e) {
        if (!Case.isCaseOpen()) {
            JOptionPane.showMessageDialog(WindowManager.getDefault().getMainWindow(),
                    "케이스를 먼저 여세요.", "sLLM 브라우저 분석", JOptionPane.INFORMATION_MESSAGE);
            return;
        }
        AgentTopComponent.openWindow();
    }
}
