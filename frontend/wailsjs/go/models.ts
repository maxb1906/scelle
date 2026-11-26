export namespace main {
	
	export class CollectRequest {
	    caseNumber: string;
	    operator: string;
	    reason: string;
	    refTime: string;
	    refTakenAt: string;
	    outDir: string;
	    forceSystem: boolean;
	    profile: string;
	    window: string;
	    passphrase: string;
	
	    static createFrom(source: any = {}) {
	        return new CollectRequest(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.caseNumber = source["caseNumber"];
	        this.operator = source["operator"];
	        this.reason = source["reason"];
	        this.refTime = source["refTime"];
	        this.refTakenAt = source["refTakenAt"];
	        this.outDir = source["outDir"];
	        this.forceSystem = source["forceSystem"];
	        this.profile = source["profile"];
	        this.window = source["window"];
	        this.passphrase = source["passphrase"];
	    }
	}
	export class DestCheck {
	    ok: boolean;
	    system: boolean;
	    exists: boolean;
	    freeBytes: number;
	    message: string;
	
	    static createFrom(source: any = {}) {
	        return new DestCheck(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.ok = source["ok"];
	        this.system = source["system"];
	        this.exists = source["exists"];
	        this.freeBytes = source["freeBytes"];
	        this.message = source["message"];
	    }
	}
	export class KitInfo {
	    found: boolean;
	    path: string;
	    label: string;
	    recipients: string[];
	    signerId: string;
	    error?: string;
	
	    static createFrom(source: any = {}) {
	        return new KitInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.found = source["found"];
	        this.path = source["path"];
	        this.label = source["label"];
	        this.recipients = source["recipients"];
	        this.signerId = source["signerId"];
	        this.error = source["error"];
	    }
	}
	export class EnvInfo {
	    version: string;
	    hostname: string;
	    elevated: boolean;
	    exeDir: string;
	    drives: winutil.Drive[];
	    defaultDest: string;
	    kit: KitInfo;
	    webviewDir: string;
	    utcNow: string;
	    tzOffsetMin: number;
	
	    static createFrom(source: any = {}) {
	        return new EnvInfo(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.version = source["version"];
	        this.hostname = source["hostname"];
	        this.elevated = source["elevated"];
	        this.exeDir = source["exeDir"];
	        this.drives = this.convertValues(source["drives"], winutil.Drive);
	        this.defaultDest = source["defaultDest"];
	        this.kit = this.convertValues(source["kit"], KitInfo);
	        this.webviewDir = source["webviewDir"];
	        this.utcNow = source["utcNow"];
	        this.tzOffsetMin = source["tzOffsetMin"];
	    }
	
		convertValues(a: any, classs: any, asMap: boolean = false): any {
		    if (!a) {
		        return a;
		    }
		    if (a.slice && a.map) {
		        return (a as any[]).map(elem => this.convertValues(elem, classs));
		    } else if ("object" === typeof a) {
		        if (asMap) {
		            for (const key of Object.keys(a)) {
		                a[key] = new classs(a[key]);
		            }
		            return a;
		        }
		        return new classs(a);
		    }
		    return a;
		}
	}

}

export namespace winutil {
	
	export class Drive {
	    root: string;
	    label: string;
	    type: string;
	    freeBytes: number;
	    system: boolean;
	
	    static createFrom(source: any = {}) {
	        return new Drive(source);
	    }
	
	    constructor(source: any = {}) {
	        if ('string' === typeof source) source = JSON.parse(source);
	        this.root = source["root"];
	        this.label = source["label"];
	        this.type = source["type"];
	        this.freeBytes = source["freeBytes"];
	        this.system = source["system"];
	    }
	}

}

