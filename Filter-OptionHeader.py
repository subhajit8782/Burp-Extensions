# coding: utf-8

from burp import IBurpExtender, IHttpListener, IScannerCheck, IProxyListener
from java.io import PrintWriter

class BurpExtender(IBurpExtender, IHttpListener, IProxyListener, IScannerCheck):

    def registerExtenderCallbacks(self, callbacks):
        self._callbacks = callbacks
        self._helpers = callbacks.getHelpers()
        self._stdout = PrintWriter(callbacks.getStdout(), True)
        
        callbacks.setExtensionName("OPTIONS Filter")
        
        # Register all listeners
        callbacks.registerHttpListener(self)
        callbacks.registerProxyListener(self)
        callbacks.registerScannerCheck(self)
        
        self._stdout.println("[OptionsFilter] Loaded successfully!")
        self._stdout.println("[OptionsFilter] - OPTIONS requests excluded from HTTP History")
        self._stdout.println("[OptionsFilter] - OPTIONS requests excluded from Active Scans")
        self._stdout.println("[OptionsFilter] - OPTIONS requests excluded from Passive Scans")

    def processProxyMessage(self, messageIsRequest, message):
        if not messageIsRequest:
            return
        
        try:
            messageInfo = message.getMessageInfo()
            request = messageInfo.getRequest()
            
            if request:
                analyzedRequest = self._helpers.analyzeRequest(messageInfo)
                method = analyzedRequest.getMethod()
                
                if method == "OPTIONS":
                    message.setInterceptAction(message.ACTION_DONT_INTERCEPT)
        except Exception as e:
            self._stdout.println("[OptionsFilter] Error in processProxyMessage: " + str(e))

    def processHttpMessage(self, toolFlag, messageIsRequest, messageInfo):
        if messageIsRequest:
            return
        
        try:
            request = messageInfo.getRequest()
            if request:
                analyzedRequest = self._helpers.analyzeRequest(messageInfo)
                method = analyzedRequest.getMethod()
                
                if method == "OPTIONS":
                    try:
                        self._callbacks.removeFromSiteMap(messageInfo)
                    except Exception:
                        pass
                    
                    try:
                        self._callbacks.removeFromProxyHistory(messageInfo)
                    except Exception:
                        pass
        except Exception as e:
            self._stdout.println("[OptionsFilter] Error in processHttpMessage: " + str(e))

    def doPassiveScan(self, baseRequestResponse):
        try:
            request = baseRequestResponse.getRequest()
            if request:
                analyzedRequest = self._helpers.analyzeRequest(baseRequestResponse)
                method = analyzedRequest.getMethod()
                
                if method == "OPTIONS":
                    return None
        except Exception as e:
            self._stdout.println("[OptionsFilter] Error in doPassiveScan: " + str(e))
        
        return None

    def doActiveScan(self, baseRequestResponse, insertionPoint):
        try:
            request = baseRequestResponse.getRequest()
            if request:
                analyzedRequest = self._helpers.analyzeRequest(baseRequestResponse)
                method = analyzedRequest.getMethod()
                
                if method == "OPTIONS":
                    return None
        except Exception as e:
            self._stdout.println("[OptionsFilter] Error in doActiveScan: " + str(e))
        
        return None

    def consolidateDuplicateIssues(self, existingIssue, newIssue):
        return -1